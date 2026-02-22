# eBPF Observabilidade - Prova de Conceito

Uma prova de conceito demonstrando instrumentação de aplicações Go via **eBPF (Extended Berkeley Packet Filter)** para capturar e monitorar logs e syscalls sem modificar o código da aplicação.

## O que é eBPF?

eBPF é um mecanismo do kernel Linux que permite executar programas sandboxados no espaço do kernel, attachados a pontos de observação (tracepoints, kprobes, uprobes). Funciona como "superpoderes" de monitoramento sem overhead significativo.

## Estrutura do Projeto

```
.
├── main.go                  # Carregador eBPF (agent)
├── bpf/
│   ├── hello.c             # Probe para capturar argumentos de execve()
│   └── hello_write.c       # Probe para capturar writes em stdout/stderr
├── server/
│   └── server.go           # Servidor HTTP de exemplo
├── go.mod                  # Módulo Go
└── bpf_bpfel.go           # Código gerado (arquitetura little-endian)
    bpf_bpfeb.go           # Código gerado (arquitetura big-endian)
```

## Como Funciona

### 1. **eBPF Programs** (`bpf/`)

- **hello.c**: Anexado ao tracepoint `sys_enter_execve`
  - Filtra por processo `server`
  - Captura argumentos de linha de comando passados via `execve()`
  - Envia via `bpf_printk()`

- **hello_write.c**: Anexado ao tracepoint `sys_enter_write`
  - Filtra por processo `server` e file descriptors 1-2 (stdout/stderr)
  - Captura até 256 bytes de texto escrito em stdout/stderr
  - Envia via `bpf_printk()`

### 2. **Agent** (`main.go`)

- Remove restrições de memória do kernel (necessário para eBPF)
- Carrega objetos eBPF compilados
- Anexa probes aos tracepoints do kernel
- Mantém o programa rodando

### 3. **Servidor de Teste** (`server/server.go`)

- HTTP simples na porta 8080
- Aceita parâmetro `msg` via query string
- Escreve em stdout via `log.Println(msg)`
- O eBPF captura essas escritas

## Construção e Execução

### Pré-requisitos

- Linux com kernel ≥ 5.8 (para CO-RE) ou ≥ 5.0 (básico)
- `clang` para compilar BPF
- Go 1.16+
- Privilégios de root para carregar eBPF

### Build

```bash
# Gerar e compilar programas eBPF
go generate

# Compilar o agent
go build -o meu-ebpf .

# Compilar o servidor de teste
cd server && go build -o server .
```

### Executar

**Terminal 1: Carregar o eBPF agent (root)**

```bash
sudo ./meu-ebpf
```

**Terminal 2: Monitorar saída do eBPF (root)**

```bash
sudo cat /sys/kernel/debug/tracing/trace_pipe | grep -E "eBPF|Robert"
```

**Terminal 3: Rodar o servidor**

```bash
cd server
./server
```

**Terminal 4: Disparar requisições**

```bash
curl 'http://localhost:8080/?msg=hello%20world'
curl 'http://localhost:8080/?msg=ebpf%20instrumentation'
```

## Saída Esperada

No `trace_pipe`, você verá:

```
<...>-12345  [001] d... 123.456789: bpf_trace_printk: eBPF-log: hello world
<...>-12345  [001] d... 123.456790: bpf_trace_printk: eBPF-log: ebpf instrumentation
```

## Limitações e Considerações

- **Stack limitado**: Buffers em eBPF são limitados (até ~256 bytes por segurança)
- **Requer root**: Carregar eBPF exige privilégios administrativos
- **Tracing overhead**: Há pequeno custo de performance ao capturar syscalls
- **Kernel dependency**: Requer kernel relativamente recente com suporte a eBPF

## Evolução para Produção

Esta PoC pode ser estendida para:
- Exportar eventos via ringbuf ao invés de `bpf_printk()`
- Correlacionar traces com span IDs (OpenTelemetry)
- Colecionar métricas de latência
- Instrumentar UProbes em funções custom de logging

## Referências

- [BPF and XDP Reference Guide](https://docs.cilium.io/en/stable/bpf/)
- [libbpf Documentation](https://github.com/libbpf/libbpf)
- [Cilium eBPF for Go](https://github.com/cilium/ebpf)

---

**Status**: Prova de Conceito (não recomendado para produção sem ajustes de performance e segurança)
