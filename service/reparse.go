package service

import (
	"errors"
	"os"
)

var errNotRegular = errors.New("не обычный файл")

// openRegular открывает обычный файл внутри root: ссылку (symlink, junction)
// и всё прочее отвергает, даже если она указывает внутрь того же каталога.
func openRegular(root *os.Root, name string) (*os.File, error) {
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if isReparse(fi) || !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	if opened, err := f.Stat(); err != nil || !os.SameFile(fi, opened) {
		f.Close()
		return nil, errors.New("файл подменён во время чтения")
	}
	return f, nil
}

// OpenInside открывает на чтение обычный файл name из каталога dir. Ни сам
// каталог, ни файл не могут быть ссылкой, а name — вести за его пределы.
func OpenInside(dir, name string) (*os.File, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if isReparse(fi) || !fi.IsDir() {
		return nil, errors.New("ссылка вместо каталога")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openRegular(root, name)
}
