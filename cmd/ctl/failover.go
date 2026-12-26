//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"wdtt-desktop/control"
)

// Переключение серверов и подписанный конфиг — возможности службы: в окне без
// неё этих команд нет.

var carrierRu = map[string]string{
	control.CarrierVK:     "звонки VK",
	control.CarrierOlcRTC: "резервный (olcRTC)",
}

// maxConfigFile — предел конфига: вместе с обёрткой запрос должен уместиться в
// предел канала управления.
const maxConfigFile = 1<<20 - 4096

// serviceData отправляет команду службе и раскладывает ответ в out.
func serviceData(req control.Request, out any) (message string, err error) {
	resp, err := svcCall(req, 30*time.Second)
	switch {
	case errors.Is(err, control.ErrNotRunning) && svcExpected():
		return "", errors.New(serviceDownHint)
	case errors.Is(err, control.ErrNotRunning):
		return "", errors.New("команда работает только со службой WDTT (установка — scripts\\install-svc.ps1)")
	case err != nil:
		return "", fmt.Errorf("служба WDTT не ответила: %w", err)
	case !resp.OK:
		return "", errors.New(resp.Error)
	}
	return resp.Message, json.Unmarshal(resp.Data, out)
}

func failed(err error) int {
	fmt.Println("Ошибка:", err)
	return 1
}

func cmdFailover(args []string) int {
	req := control.Request{Cmd: control.CmdFailover}
	switch {
	case len(args) == 0 || (len(args) == 1 && strings.EqualFold(args[0], "status")):
	case strings.EqualFold(args[0], "set"):
		cfg, err := parseFailoverSet(args[1:])
		if err != nil {
			fmt.Println(err)
			return 2
		}
		if req.Params, err = json.Marshal(cfg); err != nil {
			return failed(err)
		}
	default:
		fmt.Println("Поддерживается: wdtt failover status | set [--entries a,b] [--fallback on|off]")
		return 2
	}
	var st control.FailoverStatus
	msg, err := serviceData(req, &st)
	if err != nil {
		return failed(err)
	}
	printFailover(&st)
	if msg != "" {
		fmt.Println(msg)
	}
	return 0
}

func parseFailoverSet(args []string) (cfg control.FailoverConfig, err error) {
	for i := 0; i < len(args); i += 2 {
		if i+1 == len(args) {
			return cfg, fmt.Errorf("нет значения для %s", args[i])
		}
		value := args[i+1]
		switch strings.ToLower(args[i]) {
		case "--entries":
			entries := []string{}
			if !strings.EqualFold(value, "none") {
				for _, e := range strings.Split(value, ",") {
					if e = strings.TrimSpace(e); e != "" {
						entries = append(entries, e)
					}
				}
			}
			cfg.Entries = &entries
		case "--fallback":
			on := strings.EqualFold(value, "on")
			if !on && !strings.EqualFold(value, "off") {
				return cfg, errors.New("--fallback: on или off")
			}
			cfg.Fallback = &on
		default:
			return cfg, fmt.Errorf("неизвестный параметр %q", args[i])
		}
	}
	if cfg.Entries == nil && cfg.Fallback == nil {
		return cfg, errors.New("укажите --entries или --fallback")
	}
	return cfg, nil
}

func printFailover(st *control.FailoverStatus) {
	carrier := carrierRu[st.Carrier]
	if carrier == "" {
		carrier = "нет"
	}
	fmt.Printf("Носитель:  %s\n", carrier)
	if st.Entry != "" {
		fmt.Printf("Сервер:    %s\n", st.Entry)
	}
	health := "связь есть"
	switch {
	case st.Problem != "":
		health = "есть сбой: " + st.Problem
	case !st.Healthy:
		health = "связи нет"
	}
	fmt.Printf("Здоровье:  %s\n", health)
	if e := st.LastSwitch; e != nil {
		at := e.At
		if t, err := time.Parse(time.RFC3339, e.At); err == nil {
			at = t.Local().Format("02.01 15:04:05")
		}
		fmt.Printf("Переход:   %s ", at)
		if e.From != "" {
			fmt.Printf("%s → ", e.From)
		}
		fmt.Print(e.To)
		if e.Reason != "" {
			fmt.Printf(" (%s)", e.Reason)
		}
		fmt.Println()
	}
	entries := "нет"
	if len(st.Entries) > 0 {
		entries = strings.Join(st.Entries, ", ")
	}
	fmt.Printf("Запасные серверы: %s\n", entries)
	fallback := "выключен"
	if st.Fallback {
		fallback = "включён"
	}
	if st.FallbackError != "" {
		fallback += ", недоступен: " + st.FallbackError
	}
	fmt.Printf("Резервный носитель: %s\n", fallback)
}

func cmdConfig(args []string) int {
	req := control.Request{Cmd: control.CmdConfigStatus}
	switch {
	case len(args) == 0 || (len(args) == 1 && strings.EqualFold(args[0], "status")):
	case len(args) == 2 && strings.EqualFold(args[0], "apply"):
		raw, err := readConfigFile(args[1])
		if err != nil {
			return failed(err)
		}
		req = control.Request{Cmd: control.CmdConfigApply, Params: raw}
	default:
		fmt.Println("Поддерживается: wdtt config status | apply <файл>")
		return 2
	}
	var st control.RemoteConfigStatus
	msg, err := serviceData(req, &st)
	if err != nil {
		return failed(err)
	}
	if msg != "" {
		fmt.Println(msg)
	}
	printConfig(&st)
	if st.Problem != "" {
		return 1
	}
	return 0
}

func readConfigFile(path string) (json.RawMessage, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConfigFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxConfigFile {
		return nil, errors.New("файл слишком большой для конфига")
	}
	if !json.Valid(b) {
		return nil, errors.New("это не подписанный конфиг")
	}
	return b, nil
}

func printConfig(st *control.RemoteConfigStatus) {
	if st.Problem != "" {
		fmt.Println("Проблема:", st.Problem)
	}
	if st.Seq == 0 {
		fmt.Println("Подписанный конфиг ещё не принимался.")
	} else {
		state := "применён"
		if !st.Applied {
			state = "принят, но не применён"
		}
		if st.Expired {
			state += ", срок истёк"
		}
		fmt.Printf("Конфиг:    %d (%s), действует до %s\n", st.Seq, state, st.ExpiresAt)
		fmt.Printf("Серверы:   %s\n", strings.Join(st.Entries, ", "))
		if len(st.Skipped) > 0 {
			fmt.Printf("Пропущены (нет пароля): %s\n", strings.Join(st.Skipped, ", "))
		}
	}
	if len(st.TrustedKeys) > 0 {
		fmt.Printf("Доверенные ключи: %s\n", strings.Join(st.TrustedKeys, ", "))
	}
	if st.DevicePublicKey != "" {
		fmt.Printf("Ключ этой машины: %s\n", st.DevicePublicKey)
	}
}
