// Package fsutil 提供檔案操作小工具。
package fsutil

import (
	"os"
	"path/filepath"
)

// AtomicWrite 以「寫入暫存檔再 rename」的方式原子地覆寫檔案,
// 避免並發讀者讀到半寫入的內容(os.WriteFile 非原子)。
// 本專案寫的是小型設定檔(accounts.json),不做 fsync:原子性不受影響,
// 僅放棄「斷電當下那一存」的耐久保證。
func AtomicWrite(absPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(absPath)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	// 任一步失敗都清掉暫存檔,避免殘留。
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	// 同目錄 rename 在 Windows / Linux 皆為原子操作。
	return os.Rename(tmpName, absPath)
}
