// Package cli owns the interactive session. Workers only return results to
// the manager. A completed login publishes its token via the manager lock.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/client/application"
	"github.com/KirillBelianskiy/secure-storage/internal/client/operations"
	"github.com/KirillBelianskiy/secure-storage/internal/client/transport"
	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
	"github.com/google/uuid"
)

type session struct {
	protocol.LoginResponse
	invalid atomic.Bool
}

func (s *session) expired() bool {
	return s.invalid.Load() || !s.ExpiresAt.IsZero() && !time.Now().Before(s.ExpiresAt)
}

type console struct {
	input   *bufio.Reader
	out     io.Writer
	hide    func() (func(), error)
	files   application.Files
	jobs    *operations.Manager
	authID  int
	cleanup <-chan struct{}
	session *session
	err     error
	eof     bool
}

const menu = `1 Регистрация   2 Вход       3 Список файлов   4 Загрузить   5 Скачать
6 Удалить       7 Задачи     8 Отменить        9 Выйти       0 Завершить`

func Run(ctx context.Context, in io.Reader, out io.Writer, hide func() (func(), error), files application.Files) error {
	c := &console{input: newInput(in), out: out, hide: hide, files: files, jobs: operations.New(ctx)}
	defer func() {
		c.jobs.Stop()
		c.jobs.Wait()
		c.waitCleanup()
		if c.session != nil {
			if _, err := c.revoke(c.session.Token); err != nil {
				fmt.Fprintln(out, err)
			}
		}
	}()
	fmt.Fprintln(out, "Secure Storage · результат операций смотрите в пункте 7. Enter выбирает значение в скобках.")
	for ctx.Err() == nil {
		fmt.Fprintln(out, menu)
		c.err = nil
		cmd := strings.TrimSpace(c.ask("Команда", false))
		if cmd == "0" || c.eof {
			break
		}
		if c.err == nil {
			c.command(ctx, cmd)
		}
		if c.eof {
			break
		}
		if c.err != nil {
			fmt.Fprintln(out, "Ошибка:", c.err)
		}
	}
	if c.eof {
		return c.err
	}
	return nil
}

func (c *console) start(name string, work operations.Work) int {
	if c.err != nil || c.eof {
		return 0
	}
	id, err := c.jobs.Start(name, work)
	if err != nil {
		c.err = err
		return 0
	}
	fmt.Fprintf(c.out, "Задача #%d — %s. Статус → 7\n", id, name)
	return id
}

func (c *console) revoke(token string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := c.files.API.Logout(ctx, token); err != nil {
		if errors.Is(err, transport.HTTPError(401)) {
			return "Сессия уже недействительна", nil
		}
		return "", fmt.Errorf("локальный выход выполнен, отзыв на сервере не подтверждён: %w", err)
	}
	return "Сессия закрыта", nil
}

func (c *console) command(ctx context.Context, cmd string) {
	statuses := c.jobs.Snapshot()
	if cmd == "7" {
		if len(statuses) == 0 {
			fmt.Fprintln(c.out, "Задач пока нет")
		}
		for _, s := range statuses {
			fmt.Fprintf(c.out, "#%d %s [%s] %s\n", s.ID, s.Name, s.State, s.Result)
		}
		return
	}
	if cmd == "8" {
		c.cancelTask(statuses)
		return
	}
	for _, s := range statuses {
		if s.ID == c.authID && s.Active() {
			c.err = errors.New("дождитесь завершения операции с учётной записью (7)")
			return
		}
	}
	api := c.files.API
	if cmd == "1" || cmd == "2" {
		if c.session != nil && !c.session.expired() {
			c.err = errors.New("сначала выйдите из сессии (9)")
			return
		}
		login := strings.TrimSpace(c.ask("Логин (8–64 символа)", false))
		password := c.ask("Пароль (8–1024 байта)", true)
		if login == "" || password == "" {
			c.invalid(errors.New("введите логин и пароль"))
			return
		}
		if c.session != nil {
			c.logout(ctx)
		}
		input := protocol.CredentialsRequest{Login: login, Password: password}
		if cmd == "1" {
			c.authID = c.start("Регистрация", func(ctx context.Context) (string, error) {
				c.waitCleanup()
				return "Готово, войдите через пункт 2", api.Register(ctx, input)
			})
		} else {
			c.authID = c.start("Вход", func(ctx context.Context) (string, error) {
				c.waitCleanup()
				response, err := api.Login(ctx, input)
				if err != nil {
					return "", err
				}
				c.session = &session{LoginResponse: response}
				return "Вход выполнен до " + response.ExpiresAt.Local().Format(time.DateTime), nil
			})
		}
		return
	}
	if len(cmd) != 1 || !strings.Contains("34569", cmd) {
		c.err = errors.New("выберите пункт от 0 до 9")
		return
	}
	if c.session == nil {
		c.err = errors.New("сначала войдите (2)")
		return
	}
	if cmd == "9" {
		c.logout(ctx)
		return
	}
	if c.session.expired() {
		c.err = errors.New("сессия истекла, войдите снова (2)")
		return
	}
	token := c.session.Token
	switch cmd {
	case "3":
		c.startFile(operations.ListName, func(ctx context.Context) (string, error) {
			files, err := api.List(ctx, token)
			if err != nil {
				return "", err
			}
			if len(files) == 0 {
				return "Файлов нет", nil
			}
			var b strings.Builder
			for _, file := range files {
				fmt.Fprintf(&b, "\n%s  %d Б  %q", file.ID, file.Size, file.Path)
			}
			return b.String(), nil
		})
	case "4":
		src := c.ask("Локальный файл", false)
		path := c.ask("Путь на сервере (/папка/файл)", false)
		if src == "" || !strings.HasPrefix(path, "/") {
			c.invalid(errors.New("укажите файл и абсолютный путь на сервере"))
			return
		}
		cfg, size := c.config()
		key := c.key(size)
		c.startFile("Загрузка", func(ctx context.Context) (string, error) {
			defer clear(key)
			file, err := c.files.Upload(ctx, token, src, path, cfg, key)
			return fmt.Sprintf("%s  %d Б  %q", file.ID, file.Size, file.Path), err
		})
	case "5", "6":
		id := strings.TrimSpace(c.ask("UUID файла из списка", false))
		if len(id) != 36 || uuid.Validate(id) != nil {
			c.invalid(errors.New("неверный UUID"))
			return
		}
		if cmd == "6" {
			if strings.TrimSpace(c.ask("Для удаления введите ДА", false)) == "ДА" {
				c.startFile("Удаление", func(ctx context.Context) (string, error) { return "Файл удалён", api.Delete(ctx, token, id) })
			}
			return
		}
		dst := c.ask("Новое имя локального файла", false)
		if dst == "" {
			c.invalid(errors.New("укажите путь"))
			return
		}
		key := c.key(0)
		c.startFile("Скачивание", func(ctx context.Context) (string, error) {
			defer clear(key)
			return fmt.Sprintf("Сохранено в %q", dst), c.files.Download(ctx, token, id, dst, key)
		})
	}
}

func (c *console) startFile(name string, work operations.Work) {
	current := c.session
	c.start(name, func(ctx context.Context) (string, error) {
		result, err := work(ctx)
		if errors.Is(err, transport.HTTPError(401)) {
			current.invalid.Store(true)
		}
		return result, err
	})
}

func (c *console) waitCleanup() {
	if c.cleanup != nil {
		<-c.cleanup
	}
}

func (c *console) logout(ctx context.Context) {
	old, token := c.jobs, c.session.Token
	old.Stop()
	c.jobs = operations.New(ctx)
	c.session = nil
	// Cleanup must also finish if the new queue is stopped immediately.
	var result string
	var err error
	done := make(chan struct{})
	c.cleanup = done
	go func() {
		defer close(done)
		old.Wait()
		result, err = c.revoke(token)
	}()
	c.authID = c.start("Выход", func(context.Context) (string, error) {
		<-done
		return result, err
	})
}

func (c *console) cancelTask(statuses []operations.Status) {
	var candidates []int
	for _, s := range statuses {
		if s.Active() && s.Name != "Выход" {
			candidates = append(candidates, s.ID)
		}
	}
	if len(candidates) == 0 {
		fmt.Fprintln(c.out, "Нет задач для отмены")
		return
	}
	id, err := strconv.Atoi(strings.TrimSpace(c.ask(fmt.Sprintf("Номер задачи из %v", candidates), false)))
	if c.err != nil || c.eof {
		return
	}
	if err != nil || !slices.Contains(candidates, id) || !c.jobs.Cancel(id) {
		c.err = errors.New("нет такой активной задачи")
		return
	}
	fmt.Fprintln(c.out, "Отмена запрошена")
}
