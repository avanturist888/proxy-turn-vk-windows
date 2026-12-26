// Сбойная версия службы для сквозного теста: падает сразу после запуска.
package main

import "os"

func main() { os.Exit(3) }
