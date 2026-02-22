package main

import (
	"fmt"
	"log"
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	// Pega o parâmetro 'msg' da URL: ex: /log?msg=OlaRobert
	msg := r.URL.Query().Get("msg")
	if msg == "" {
		msg = "sem_parametro"
	}

	//fmt.Fprintf(w, "Enviando para o eBPF: %s\n", msg)

	// Usa logger que escreve em stdout (gera syscall write)
	log.Println(msg)
}

func main() {
	http.HandleFunc("/", handler)

	fmt.Println("Servidor iniciado em http://localhost:8080")

	if err := http.ListenAndServe(":8080", nil); err != nil {
		log.Fatalf("Erro ao iniciar servidor: %s", err)
	}
}
