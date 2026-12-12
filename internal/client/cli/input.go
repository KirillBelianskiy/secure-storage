package cli

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
)

func (c *console) number(label string, def, min, max int) int {
	line := strings.TrimSpace(c.ask(fmt.Sprintf("%s [%d]", label, def), false))
	if line == "" {
		return def
	}
	n, err := strconv.Atoi(line)
	if err != nil || n < min || n > max {
		c.invalid(fmt.Errorf("ожидается число от %d до %d", min, max))
		return def
	}
	return n
}

func (c *console) invalid(err error) {
	if c.err == nil && !c.eof {
		c.err = err
	}
}

func (c *console) key(size int) []byte {
	label := "Ключ в hex"
	if size != 0 {
		label += fmt.Sprintf(" (%d знаков)", 2*size)
	}
	key, err := hex.DecodeString(c.ask(label, true))
	if err != nil || len(key) < 1 || len(key) > 255 || size != 0 && len(key) != size {
		c.invalid(errors.New("неверная длина или формат ключа, используйте пары цифр 0–9, a–f"))
	}
	return key
}

func (c *console) config() (symmetric.Config, int) {
	cfg := symmetric.Config{Mode: modes.CBC, Padding: padding.PKCS7}
	choice := c.number("CBC + PKCS7 · 1 RC5-64/20/16 · 2 MacGuffin · 3 RC5 с настройкой w/r/b", 1, 1, 3)
	if choice == 2 {
		cfg.Algorithm = symmetric.MacGuffin
		return cfg, 16
	}
	cfg.Algorithm = symmetric.RC5
	params := &symmetric.RC5Params{W: 64, R: 20, B: 16}
	if choice == 3 {
		params.W = c.number("w (16, 32, 64)", params.W, 16, 64)
		if params.W != 16 && params.W != 32 && params.W != 64 {
			c.invalid(errors.New("w должен быть 16, 32 или 64"))
		}
		params.R = c.number("r — раунды", params.R, 1, 255)
		params.B = c.number("b — байты ключа", params.B, 1, 255)
	}
	cfg.RC5 = params
	return cfg, params.B
}

const maxLine = 64 << 10

func newInput(in io.Reader) *bufio.Reader {
	// Leave room for CRLF even when the value is exactly maxLine bytes.
	return bufio.NewReaderSize(in, maxLine+2)
}

func (c *console) ask(label string, secret bool) string {
	if c.err != nil || c.eof {
		return ""
	}

	if secret && c.hide != nil {
		restore, err := c.hide()
		if err != nil {
			c.err = err
			return ""
		}
		defer func() { restore(); fmt.Fprintln(c.out) }()
	}
	fmt.Fprint(c.out, label, "> ")
	line, err := c.input.ReadSlice('\n')
	tooLong := errors.Is(err, bufio.ErrBufferFull)
	for errors.Is(err, bufio.ErrBufferFull) {
		_, err = c.input.ReadSlice('\n')
	}
	if err != nil && !errors.Is(err, io.EOF) {
		c.eof, c.err = true, err
		return ""
	}
	if !tooLong && len(line) == 0 {
		c.eof = true
		return ""
	}
	if !tooLong && line[len(line)-1] == '\n' {
		line = bytes.TrimSuffix(line[:len(line)-1], []byte{'\r'})
	}
	if tooLong || len(line) > maxLine {
		c.err = errors.New("слишком длинная строка (максимум 64 КиБ)")
		return ""
	}
	return string(line)
}
