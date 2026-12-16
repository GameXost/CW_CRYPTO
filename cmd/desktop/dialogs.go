package main

import (
	"context"
	"path"

	"cryp/coursework/client"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type Dialogs struct {
	ctx context.Context
}

func (d *Dialogs) startup(ctx context.Context) {
	d.ctx = ctx
}

func (d *Dialogs) OpenFile(title string) (string, error) {
	return runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{
		Title: title, ResolvesAliases: true,
	})
}

func (d *Dialogs) SaveAs(remote string) (string, error) {
	return runtime.SaveFileDialog(d.ctx, runtime.SaveDialogOptions{
		Title:                "Сохранить расшифрованный файл",
		DefaultFilename:      path.Base(remote),
		CanCreateDirectories: true,
	})
}

func (d *Dialogs) NewKey(bits int) (string, error) {
	file, err := runtime.SaveFileDialog(d.ctx, runtime.SaveDialogOptions{
		Title:                "Сохранить новый ключ",
		DefaultFilename:      "key.hex",
		CanCreateDirectories: true,
	})
	if err != nil || file == "" {
		return "", err
	}
	if err := client.GenerateKey(file, bits); err != nil {
		return "", err
	}
	return file, nil
}
