package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"os"

	"cryp/coursework/client"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed frontend
var frontend embed.FS

func main() {
	address := flag.String("server", "http://127.0.0.1:8080", "адрес сервера")
	flag.Parse()
	if err := run(*address); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(address string) error {
	api, err := client.New(address)
	if err != nil {
		return err
	}
	app := &App{api: api, address: address}
	dialogs := &Dialogs{}
	return wails.Run(&options.App{
		Title: "Файловое хранилище", Width: 416, Height: 362,
		MinWidth: 360, MinHeight: 330,
		AssetServer: &assetserver.Options{Assets: frontend},
		DragAndDrop: &options.DragAndDrop{EnableFileDrop: true, DisableWebViewDrop: true},
		OnStartup:   dialogs.startup,
		OnShutdown:  func(context.Context) { app.Logout() },
		Bind:        []any{app, dialogs},
	})
}
