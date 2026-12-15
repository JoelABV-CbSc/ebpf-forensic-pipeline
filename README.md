# eBPF Forensic Agent – Pipeline

**Proyecto Capstone · Ingeniería en Ciberseguridad UDLA**
Autores: Joel Burbano · Ricardo Pazmiño

---

## Estructura

```
ebpf-forensic-agent/
├── main.go                        # Agente forense en Go (binario principal)
├── go.mod                         # Módulo Go y dependencias
├── Dockerfile                     # Imagen Docker minimal (debian:stable-slim)
├── manifests/
│   ├── tracing_policy.yaml        # TracingPolicy de Cilium Tetragon (4 syscalls)
│   └── agent-daemonset.yaml       # DaemonSet Kubernetes + Secrets (MinIO + NG-SIEM)
└── README.md
```

## Requisitos del entorno

| Componente       | Versión mínima |
|------------------|----------------|
| Linux kernel     | 5.10           |
| Kubernetes       | 1.26+          |
| Cilium Tetragon  | 1.1.0          |
| MinIO            | RELEASE.2024-01-31 |
| Go               | 1.22           |

## Despliegue rápido

### 1. Instalar Cilium Tetragon

```bash
helm repo add cilium https://helm.cilium.io && helm repo update
helm install tetragon cilium/tetragon \
    --namespace kube-system \
    --version 1.1.0 \
    --set tetragon.exportFilename=/var/run/cilium/tetragon/tetragon.log
```

### 2. Aplicar la TracingPolicy

```bash
kubectl apply -f manifests/tracing_policy.yaml
kubectl get tracingpolicies   # debe mostrar ebpf-forensic-sensor
```

### 3. Configurar MinIO con Object Lock

```bash
mc mb local/evidencias-forenses --with-lock
mc retention set --default COMPLIANCE 365d local/evidencias-forenses
```

### 4. Compilar y desplegar el agente

```bash
# Compilar binario estático
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o forensic-agent .

# Docker + k3s
docker build -t forensic-agent:v2 .
docker save forensic-agent:v2 | sudo k3s ctr images import -

# Desplegar
kubectl apply -f manifests/agent-daemonset.yaml
kubectl -n kube-system get pods -l app=forensic-agent
```

## Syscalls interceptadas (MITRE ATT&CK)

| Syscall    | Técnica MITRE  | Descripción                        |
|------------|----------------|------------------------------------|
| execve     | T1059.004      | Ejecución de binarios / shells     |
| openat     | T1105          | Escritura de nuevos binarios       |
| connect    | T1105          | Conexiones C2 salientes            |
| clone      | T1611          | Escape de contenedor (CLONE_NEWNS) |

## Pipeline forense

```
syscall → eBPF (Tetragon) → JSON log → consumeTetragonEvents()
       → extractForensicArtifacts(/proc/PID/)
       → packageAndSign() → .tar.gz + SHA-256
       → uploadToWORMStorage() → MinIO / S3 Object Lock COMPLIANCE 365d
       → uploadToNGSIEMBucket() → S3 + SQS → CrowdStrike NG-SIEM (correlación)
```

Latencia total promedio: **~206 ms** (detección → confirmación WORM)

## Integración CrowdStrike NG-SIEM

Cada paquete forense firmado se sube también a un bucket S3 independiente
(`udla-ebpf-forensic-ngsiem-joel2026`) con notificación de eventos hacia una
cola SQS, consumida por el conector S3+SQS de CrowdStrike NG-SIEM para
correlación de eventos de seguridad. Las credenciales de escritura usadas por
el agente están separadas (política IAM de solo escritura, `s3:PutObject`) de
las credenciales de solo lectura usadas por el conector de CrowdStrike, bajo
el principio de mínimo privilegio.

## Escenarios de ataque validados (MITRE Caldera)

| Escenario | Técnica MITRE ATT&CK                  | Estado      |
|-----------|----------------------------------------|-------------|
| 1         | T1059.004 — Unix Shell                  | Detectado ✓ |
| 2         | T1105 — Ingress Tool Transfer           | Detectado ✓ |
| 3         | T1611 — Escape to Host                  | Detectado ✓ |
