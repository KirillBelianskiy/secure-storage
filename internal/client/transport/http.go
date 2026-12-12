// Package transport implements the public HTTP protocol. Session tokens are
// explicit arguments so an outstanding request cannot switch identities.
package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
	"github.com/google/uuid"
)

const maxJSON = 16 << 20

var errJSONTooLarge = errors.New("ответ сервера в JSON превышает лимит 16 МиБ")

type Client struct {
	base string
	http http.Client
}

func New(address string, rt http.RoundTripper) (*Client, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, errors.New("укажите адрес сервера http(s)://хост:порт без учётных данных")
	}
	return &Client{strings.TrimRight(address, "/") + "/api/v1", http.Client{
		Transport: rt, Timeout: 5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

type HTTPError int

func (e HTTPError) Error() string {
	msg := map[HTTPError]string{400: "проверьте логин, пароль или путь", 401: "неверные данные входа или истекла сессия", 404: "файл не найден", 409: "логин или путь уже занят", 413: "превышен размер запроса"}[e]
	if msg == "" {
		msg = "неожиданный ответ сервера"
	}
	return fmt.Sprintf("HTTP %d — %s", e, msg)
}

func (c *Client) do(ctx context.Context, method, path, token, content string, body io.Reader, status int, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if content != "" {
		req.Header.Set("Content-Type", content)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("запрос к серверу: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status {
		return HTTPError(resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if dst, ok := out.(io.Writer); ok {
		if resp.ContentLength < 0 {
			return errors.New("сервер не указал размер файла")
		}
		n, err := io.Copy(dst, resp.Body)
		if err == nil && n != resp.ContentLength {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	if resp.ContentLength > maxJSON {
		return errJSONTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxJSON+1))
	if len(data) > maxJSON {
		return errJSONTooLarge
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func (c *Client) credentials(ctx context.Context, action string, input protocol.CredentialsRequest, status int, out any) error {
	data, err := json.Marshal(input)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return c.do(ctx, "POST", "/auth/"+action, "", "application/json", bytes.NewReader(data), status, out)
}

func (c *Client) Register(ctx context.Context, input protocol.CredentialsRequest) error {
	return c.credentials(ctx, "register", input, 201, new(protocol.UserResponse))
}

func (c *Client) Login(ctx context.Context, input protocol.CredentialsRequest) (protocol.LoginResponse, error) {
	var result protocol.LoginResponse
	err := c.credentials(ctx, "login", input, 200, &result)
	if err == nil && result.Token == "" {
		err = errors.New("сервер не выдал токен")
	}
	return result, err
}

func (c *Client) Logout(ctx context.Context, token string) error {
	return c.do(ctx, "POST", "/auth/logout", token, "", nil, 204, nil)
}

func (c *Client) List(ctx context.Context, token string) ([]protocol.FileResponse, error) {
	var files []protocol.FileResponse
	err := c.do(ctx, "GET", "/files", token, "", nil, 200, &files)
	return files, err
}

func (c *Client) Upload(ctx context.Context, token, path string, src io.Reader) (protocol.FileResponse, error) {
	// Only the multipart framing lives in memory. The transport pulls file
	// bytes on demand, without a writer goroutine blocked on an io.Pipe.
	var frame bytes.Buffer
	var file protocol.FileResponse
	w := multipart.NewWriter(&frame)
	if err := w.WriteField(protocol.UploadPathField, path); err != nil {
		return file, err
	}
	if _, err := w.CreateFormFile(protocol.UploadFileField, "container.ssfc"); err != nil {
		return file, err
	}
	split := frame.Len()
	if err := w.Close(); err != nil {
		return file, err
	}
	data := frame.Bytes()
	body := io.MultiReader(bytes.NewReader(data[:split]), src, bytes.NewReader(data[split:]))
	err := c.do(ctx, "POST", "/files", token, w.FormDataContentType(), body, 201, &file)
	return file, err
}

func (c *Client) Download(ctx context.Context, token, id string, dst io.Writer) error {
	if err := uuid.Validate(id); err != nil {
		return errors.New("неверный UUID файла")
	}
	return c.do(ctx, "GET", "/files/"+id, token, "", nil, 200, dst)
}

func (c *Client) Delete(ctx context.Context, token, id string) error {
	if err := uuid.Validate(id); err != nil {
		return errors.New("неверный UUID файла")
	}
	return c.do(ctx, "DELETE", "/files/"+id, token, "", nil, 204, nil)
}
