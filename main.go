package main

// Aqui está a instrução mágica que o 'go generate' procura:
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go bpf bpf/hello_write.c
import (
	"log"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	// 1. Remove restrições de memória (Obrigatório para eBPF)
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	// 2. Carrega os objetos eBPF que foram gerados
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("Erro ao carregar objetos: %v", err)
	}
	defer objs.Close()

	// 3. Anexa ao Tracepoint de escrita (write) para capturar logs em stdout
	tp, err := link.Tracepoint("syscalls", "sys_enter_write", objs.HandleWrite, nil)
	if err != nil {
		log.Fatalf("Erro ao anexar tracepoint: %v", err)
	}
	defer tp.Close()

	log.Println("Aguardando processos iniciarem... Pressione Ctrl+C para sair.")

	// Mantém o programa rodando
	for {
		time.Sleep(time.Second)
	}
}
