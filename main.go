// ============================================================
// AGENTE FORENSE eBPF — Prueba de Concepto (POC)
// Proyecto Capstone — Ingeniería de Ciberseguridad UDLA
// Autores: Joel Burbano · Ricardo Pazmiño
//
// DESCRIPCIÓN:
// Este agente escucha el stream de alertas JSON generado por
// Cilium Tetragon (sensor eBPF en el kernel), localiza el
// proceso comprometido en /proc/[PID]/, extrae los artefactos
// forenses volátiles, los empaqueta con firma SHA-256 y los
// sube a un repositorio inmutable (MinIO / Amazon S3 WORM).
//
// Además, sube una copia del paquete a un bucket S3 real
// (udla-ebpf-forensic-ngsiem-joel2026) conectado vía S3+SQS
// al conector de CrowdStrike NG-SIEM, para correlación de
// eventos de seguridad.
// ============================================================

package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// ── Configuración del agente ──────────────────────────────────
var (
	// Endpoint del repositorio inmutable (MinIO local o S3)
	StorageEndpoint  = env("MINIO_ENDPOINT", "localhost:9000")
	StorageBucket    = env("MINIO_BUCKET", "evidencia-forense")
	StorageAccessKey = env("MINIO_ACCESS_KEY", "admin")
	StorageSecretKey = env("MINIO_SECRET_KEY", "secret123")
	StorageUseSSL    = os.Getenv("MINIO_USE_SSL") == "true"

	// Bucket S3 real para el conector CrowdStrike NG-SIEM (S3+SQS)
	// Si NGSIEMAccessKey/NGSIEMSecretKey no están configuradas,
	// este paso se omite sin afectar el resto del pipeline.
	NGSIEMEndpoint  = env("NGSIEM_S3_ENDPOINT", "s3.us-east-2.amazonaws.com")
	NGSIEMBucket    = env("NGSIEM_S3_BUCKET", "udla-ebpf-forensic-ngsiem-joel2026")
	NGSIEMRegion    = env("NGSIEM_S3_REGION", "us-east-2")
	NGSIEMAccessKey = os.Getenv("NGSIEM_S3_ACCESS_KEY")
	NGSIEMSecretKey = os.Getenv("NGSIEM_S3_SECRET_KEY")

	// Directorio local temporal para empaquetar artefactos
	TempDir = "/tmp/forensic-agent"

	// Syscalls críticas que activan el triage forense
	// Basadas en TracingPolicies de Cilium Tetragon
	TriggerSyscalls = "execve,openat,connect,clone"
)

// ── Estructura del evento eBPF (Tetragon JSON output) ────────
// Representa el JSON emitido por Cilium Tetragon al interceptar
// una syscall crítica en el kernel de Linux.
type TetragonEvent struct {
	ProcessExec   *ProcessExec   `json:"process_exec,omitempty"`
	ProcessKprobe *ProcessKprobe `json:"process_kprobe,omitempty"`
	Time          string         `json:"time"`
}

type ProcessExec struct {
	Process ProcessInfo `json:"process"`
}

type ProcessKprobe struct {
	Process      ProcessInfo `json:"process"`
	FunctionName string      `json:"function_name"`
	Args         []KprobeArg `json:"args"`
}

type ProcessInfo struct {
	PID         uint32  `json:"pid"`
	UID         uint32  `json:"uid"`
	Binary      string  `json:"binary"`
	Arguments   string  `json:"arguments"`
	ContainerID string  `json:"docker"`
	Pod         PodInfo `json:"pod"`
}

type PodInfo struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

type KprobeArg struct {
	StringArg string `json:"string_arg,omitempty"`
	IntArg    int64  `json:"int_arg,omitempty"`
}

// ── Paquete forense generado por el agente ────────────────────
type ForensicPackage struct {
	IncidentID   string    `json:"incident_id"`
	Timestamp    time.Time `json:"timestamp"`
	PID          uint32    `json:"pid"`
	ContainerID  string    `json:"container_id"`
	PodName      string    `json:"pod_name"`
	Namespace    string    `json:"namespace"`
	Binary       string    `json:"binary"`
	TriggerEvent string    `json:"trigger_event"`
	Artifacts    []string  `json:"artifacts_collected"`
	SHA256Hash   string    `json:"sha256_hash"`
	StoragePath  string    `json:"storage_path"`
	NGSIEMPath   string    `json:"ngsiem_s3_path,omitempty"`
}

// ── Artefactos extraídos de /proc/[PID]/ ─────────────────────
var procArtifacts = []string{
	"cmdline",
	"status",
	"maps",
	"environ",
	"exe",
	"net/tcp",
	"net/tcp6",
	"net/udp",
	"io",
}

// ============================================================
// COMPONENTE 1: CONSUMIDOR DE ALERTAS eBPF
// ============================================================

func consumeTetragonEvents(eventChan chan<- TetragonEvent, wg *sync.WaitGroup) {
	defer wg.Done()
	log.Println("[AGENTE] Escuchando alertas del sensor eBPF (Cilium Tetragon)...")

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		var event TetragonEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			log.Printf("[WARN] No se pudo parsear evento: %v", err)
			continue
		}

		if isForensicTrigger(event) {
			log.Printf("[ALERTA] Evento forense detectado a las %s", event.Time)
			eventChan <- event
		}
	}

	if err := scanner.Err(); err != nil {
		log.Printf("[ERROR] Error leyendo stream de Tetragon: %v", err)
	}
}

func isForensicTrigger(event TetragonEvent) bool {
	if event.ProcessExec != nil {
		bin := event.ProcessExec.Process.Binary
		for _, shell := range []string{"sh", "bash", "zsh", "dash", "python", "perl"} {
			if strings.HasSuffix(bin, shell) {
				return true
			}
		}
	}
	if event.ProcessKprobe != nil {
		fn := event.ProcessKprobe.FunctionName
		triggers := []string{"sys_connect", "sys_execve", "sys_clone"}
		for _, t := range triggers {
			if strings.Contains(fn, t) {
				return true
			}
		}
	}
	return false
}

// ============================================================
// COMPONENTE 2: EXTRACTOR DE ARTEFACTOS /proc/[PID]/
// ============================================================

func extractForensicArtifacts(pid uint32, incidentID string) (string, []string, error) {
	outputDir := filepath.Join(TempDir, incidentID)
	if err := os.MkdirAll(outputDir, 0700); err != nil {
		return "", nil, fmt.Errorf("error creando directorio temporal: %w", err)
	}

	procPath := fmt.Sprintf("/proc/%d", pid)
	collected := []string{}

	log.Printf("[TRIAGE] Extrayendo artefactos de %s", procPath)

	for _, artifact := range procArtifacts {
		srcPath := filepath.Join(procPath, artifact)
		dstPath := filepath.Join(outputDir, strings.ReplaceAll(artifact, "/", "_"))

		data, err := os.ReadFile(srcPath)
		if err != nil {
			log.Printf("[WARN] Artefacto no disponible: %s (%v)", artifact, err)
			continue
		}

		if err := os.WriteFile(dstPath, data, 0600); err != nil {
			log.Printf("[WARN] Error guardando %s: %v", artifact, err)
			continue
		}

		collected = append(collected, artifact)
		log.Printf("[TRIAGE] ✓ Capturado: %s (%d bytes)", artifact, len(data))
	}

	fdPath := filepath.Join(procPath, "fd")
	fdLinks, err := os.ReadDir(fdPath)
	if err == nil {
		fdInfo := ""
		for _, fd := range fdLinks {
			link, _ := os.Readlink(filepath.Join(fdPath, fd.Name()))
			fdInfo += fmt.Sprintf("fd/%s -> %s\n", fd.Name(), link)
		}
		dstFD := filepath.Join(outputDir, "fd_list.txt")
		os.WriteFile(dstFD, []byte(fdInfo), 0600)
		collected = append(collected, "fd/ (descriptores de archivo)")
		log.Printf("[TRIAGE] ✓ Capturado: fd/ (%d descriptores)", len(fdLinks))
	}

	return outputDir, collected, nil
}

// ============================================================
// COMPONENTE 3: EMPAQUETADOR CON FIRMA SHA-256
// ============================================================

func packageAndSign(artifactDir, incidentID string) (string, string, error) {
	tarPath := filepath.Join(TempDir, incidentID+".tar.gz")

	tarFile, err := os.Create(tarPath)
	if err != nil {
		return "", "", fmt.Errorf("error creando paquete: %w", err)
	}
	defer tarFile.Close()

	hasher := sha256.New()
	multiWriter := io.MultiWriter(tarFile, hasher)

	gzWriter := gzip.NewWriter(multiWriter)
	tarWriter := tar.NewWriter(gzWriter)

	err = filepath.Walk(artifactDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		relPath, _ := filepath.Rel(artifactDir, path)
		header := &tar.Header{
			Name:    relPath,
			Size:    info.Size(),
			Mode:    int64(info.Mode()),
			ModTime: info.ModTime(),
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tarWriter, f)
		return err
	})

	tarWriter.Close()
	gzWriter.Close()

	if err != nil {
		return "", "", fmt.Errorf("error empaquetando artefactos: %w", err)
	}

	sha256Hash := hex.EncodeToString(hasher.Sum(nil))
	log.Printf("[FIRMA] SHA-256 del paquete: %s", sha256Hash)

	return tarPath, sha256Hash, nil
}

// ============================================================
// COMPONENTE 4: CARGA A REPOSITORIO INMUTABLE (MinIO / S3 WORM)
// ============================================================

func uploadToWORMStorage(tarPath, incidentID, sha256Hash string) (string, error) {
	client, err := minio.New(StorageEndpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(StorageAccessKey, StorageSecretKey, ""),
		Secure: StorageUseSSL,
	})
	if err != nil {
		return "", fmt.Errorf("error conectando al repositorio: %w", err)
	}

	objectName := fmt.Sprintf(
		"incidentes/%s/%s.tar.gz",
		time.Now().Format("2006/01/02"),
		incidentID,
	)

	file, err := os.Open(tarPath)
	if err != nil {
		return "", fmt.Errorf("error abriendo paquete: %w", err)
	}
	defer file.Close()

	fileInfo, _ := file.Stat()

	uploadInfo, err := client.PutObject(
		context.Background(),
		StorageBucket,
		objectName,
		file,
		fileInfo.Size(),
		minio.PutObjectOptions{
			ContentType: "application/gzip",
			UserMetadata: map[string]string{
				"X-Forensic-IncidentID": incidentID,
				"X-Forensic-SHA256":     sha256Hash,
				"X-Forensic-Timestamp":  time.Now().UTC().Format(time.RFC3339),
				"X-Forensic-Agent":      "ebpf-forensic-agent-v1.0",
			},
		},
	)
	if err != nil {
		return "", fmt.Errorf("error subiendo a bóveda WORM: %w", err)
	}

	storagePath := fmt.Sprintf("s3://%s/%s (ETag: %s)",
		StorageBucket, objectName, uploadInfo.ETag)

	log.Printf("[WORM] ✓ Evidencia almacenada en: %s", storagePath)
	return storagePath, nil
}

// ============================================================
// COMPONENTE 4-B: CARGA ADICIONAL AL BUCKET S3 DE CrowdStrike NG-SIEM
// ============================================================

func uploadToNGSIEMBucket(tarPath, incidentID, sha256Hash string) (string, error) {
	if NGSIEMAccessKey == "" || NGSIEMSecretKey == "" {
		return "", fmt.Errorf("NGSIEM_S3_ACCESS_KEY/NGSIEM_S3_SECRET_KEY no configuradas, paso omitido")
	}

	client, err := minio.New(NGSIEMEndpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(NGSIEMAccessKey, NGSIEMSecretKey, ""),
		Secure: true,
		Region: NGSIEMRegion,
	})
	if err != nil {
		return "", fmt.Errorf("error conectando al bucket NG-SIEM: %w", err)
	}

	objectName := fmt.Sprintf(
		"incidentes/%s/%s.tar.gz",
		time.Now().Format("2006/01/02"),
		incidentID,
	)

	file, err := os.Open(tarPath)
	if err != nil {
		return "", fmt.Errorf("error abriendo paquete: %w", err)
	}
	defer file.Close()

	fileInfo, _ := file.Stat()

	uploadInfo, err := client.PutObject(
		context.Background(),
		NGSIEMBucket,
		objectName,
		file,
		fileInfo.Size(),
		minio.PutObjectOptions{
			ContentType: "application/gzip",
			UserMetadata: map[string]string{
				"X-Forensic-IncidentID": incidentID,
				"X-Forensic-SHA256":     sha256Hash,
				"X-Forensic-Timestamp":  time.Now().UTC().Format(time.RFC3339),
				"X-Forensic-Agent":      "ebpf-forensic-agent-v1.0",
			},
		},
	)
	if err != nil {
		return "", fmt.Errorf("error subiendo al bucket NG-SIEM: %w", err)
	}

	storagePath := fmt.Sprintf("s3://%s/%s (ETag: %s)",
		NGSIEMBucket, objectName, uploadInfo.ETag)

	log.Printf("[NG-SIEM] ✓ Copia de evidencia enviada a: %s", storagePath)
	return storagePath, nil
}

// ============================================================
// COMPONENTE 5: PROCESADOR DE INCIDENTES (Pipeline completo)
// ============================================================

func processForensicEvent(event TetragonEvent, wg *sync.WaitGroup) {
	defer wg.Done()

	var pid uint32
	var containerID, podName, namespace, binary, triggerType string

	if event.ProcessExec != nil {
		p := event.ProcessExec.Process
		pid, containerID = p.PID, p.ContainerID
		podName, namespace = p.Pod.Name, p.Pod.Namespace
		binary, triggerType = p.Binary, "execve"
	} else if event.ProcessKprobe != nil {
		p := event.ProcessKprobe.Process
		pid, containerID = p.PID, p.ContainerID
		podName, namespace = p.Pod.Name, p.Pod.Namespace
		binary = p.Binary
		triggerType = event.ProcessKprobe.FunctionName
	} else {
		return
	}

	incidentID := fmt.Sprintf("INC-%s-%d",
		time.Now().Format("20060102-150405"), pid)

	log.Printf("\n%s", strings.Repeat("=", 60))
	log.Printf("[INCIDENTE] %s", incidentID)
	log.Printf("[INCIDENTE] PID: %d | Binary: %s", pid, binary)
	log.Printf("[INCIDENTE] Contenedor: %s | Pod: %s/%s", containerID, namespace, podName)
	log.Printf("[INCIDENTE] Trigger: %s", triggerType)
	log.Printf("%s\n", strings.Repeat("=", 60))

	log.Println("[ETAPA 1/5] Extrayendo artefactos volátiles de /proc/...")
	artifactDir, artifacts, err := extractForensicArtifacts(pid, incidentID)
	if err != nil {
		log.Printf("[ERROR] Fallo en extracción: %v", err)
		return
	}
	log.Printf("[ETAPA 1/5] ✓ %d artefactos capturados", len(artifacts))

	log.Println("[ETAPA 2/5] Empaquetando y firmando paquete forense...")
	tarPath, sha256Hash, err := packageAndSign(artifactDir, incidentID)
	if err != nil {
		log.Printf("[ERROR] Fallo en empaquetado: %v", err)
		return
	}
	log.Printf("[ETAPA 2/5] ✓ Paquete firmado: SHA-256=%s", sha256Hash[:16]+"...")

	log.Println("[ETAPA 3/5] Subiendo evidencia a repositorio WORM...")
	storagePath, err := uploadToWORMStorage(tarPath, incidentID, sha256Hash)
	if err != nil {
		log.Printf("[WARN] Fallo al subir a WORM, evidencia preservada localmente: %s", tarPath)
		storagePath = "local://" + tarPath
	}
	log.Printf("[ETAPA 3/5] ✓ Evidencia en bóveda: %s", storagePath)

	log.Println("[ETAPA 4/5] Enviando copia al bucket S3 de NG-SIEM...")
	ngsiemPath, err := uploadToNGSIEMBucket(tarPath, incidentID, sha256Hash)
	if err != nil {
		log.Printf("[WARN] No se envió copia a NG-SIEM: %v", err)
		ngsiemPath = ""
	} else {
		log.Printf("[ETAPA 4/5] ✓ Copia enviada a NG-SIEM: %s", ngsiemPath)
	}

	pkg := ForensicPackage{
		IncidentID:   incidentID,
		Timestamp:    time.Now().UTC(),
		PID:          pid,
		ContainerID:  containerID,
		PodName:      podName,
		Namespace:    namespace,
		Binary:       binary,
		TriggerEvent: triggerType,
		Artifacts:    artifacts,
		SHA256Hash:   sha256Hash,
		StoragePath:  storagePath,
		NGSIEMPath:   ngsiemPath,
	}

	reportPath := filepath.Join(TempDir, incidentID+"_report.json")
	reportJSON, _ := json.MarshalIndent(pkg, "", "  ")
	os.WriteFile(reportPath, reportJSON, 0600)

	log.Printf("[ETAPA 5/5] ✓ Reporte forense generado: %s", reportPath)
	log.Printf("\n[COMPLETADO] Incidente %s procesado exitosamente", incidentID)
	log.Printf("[CADENA DE CUSTODIA] SHA-256: %s\n", sha256Hash)

	os.RemoveAll(artifactDir)
}

// ============================================================
// MAIN — Punto de entrada del agente forense
// ============================================================

func main() {
	log.Println("╔══════════════════════════════════════════════════╗")
	log.Println("║     AGENTE FORENSE eBPF — POC v1.0              ║")
	log.Println("║     Proyecto Capstone UDLA — Ciberseguridad     ║")
	log.Println("╚══════════════════════════════════════════════════╝")

	if err := os.MkdirAll(TempDir, 0700); err != nil {
		log.Fatalf("[FATAL] No se pudo crear directorio temporal: %v", err)
	}

	if NGSIEMAccessKey == "" || NGSIEMSecretKey == "" {
		log.Println("[NG-SIEM] Credenciales no configuradas — se omitirá la copia a S3 NG-SIEM")
	} else {
		log.Printf("[NG-SIEM] Copia habilitada hacia s3://%s (%s)", NGSIEMBucket, NGSIEMRegion)
	}

	eventChan := make(chan TetragonEvent, 10)

	var consumerWG sync.WaitGroup
	var processorWG sync.WaitGroup

	consumerWG.Add(1)
	go consumeTetragonEvents(eventChan, &consumerWG)

	go func() {
		for event := range eventChan {
			processorWG.Add(1)
			go processForensicEvent(event, &processorWG)
		}
	}()

	consumerWG.Wait()
	close(eventChan)

	processorWG.Wait()

	log.Println("[AGENTE] Pipeline forense completado. Saliendo.")
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
