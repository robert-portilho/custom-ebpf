package main

// Aqui está a instrução mágica que o 'go generate' procura:
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go bpf bpf/hello_write.c
import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Estrutura que corresponde a struct write_event em hello_write.c
type WriteEvent struct {
	Message [256]byte
}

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

	log.Println("eBPF carregado! Capturando logs do servidor...")

	// 4. Cria um reader para o ring buffer
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("Erro ao criar ringbuf reader: %v", err)
	}
	defer rd.Close()

	// 5. Loop para ler eventos do ring buffer
	for {
		record, err := rd.Read()
		if err != nil {
			log.Printf("Erro ao ler ringbuf: %v", err)
			continue
		}

		// Parse do evento diretamente dos bytes do RawSample
		var event WriteEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("Erro ao parsear evento: %v", err)
			continue
		}

		// Imprime na console (converte C string para Go string)
		msg := string(event.Message[:clen(event.Message[:])])
		fmt.Printf("[eBPF] %s", msg)
	}
}

// clen retorna o tamanho da string até encontrar null terminator
func clen(n []byte) int {
	for i := 0; i < len(n); i++ {
		if n[i] == 0 {
			return i
		}
	}
	return len(n)
}
