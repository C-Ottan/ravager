// ── proxy/telegram.go ────────────────────────────────────────
package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"time"
)

type TelegramClient struct {
	BotToken string
	ChatID   string
}

// telegramAPIBase is the Bot API root, read per call so a test can point it at
// a local server instead of api.telegram.org, and so an operator in a
// restricted network can route through a mirror with RAVAGER_TELEGRAM_API.
func telegramAPIBase() string {
	if v := strings.TrimSpace(os.Getenv("RAVAGER_TELEGRAM_API")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "https://api.telegram.org"
}

func NewTelegramClient(token, chatID string) *TelegramClient {
	if token == "" || chatID == "" {
		return nil
	}
	return &TelegramClient{BotToken: token, ChatID: chatID}
}

func (t *TelegramClient) SendAlert(message string) {
	url := fmt.Sprintf("%s/bot%s/sendMessage", telegramAPIBase(), t.BotToken)
	payload := map[string]string{"chat_id": t.ChatID, "text": message, "parse_mode": "HTML"}
	body, _ := json.Marshal(payload)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("[Telegram] send error: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		log.Printf("[Telegram] api error %d: %s", resp.StatusCode, b)
	}
}

// SendText posts one message and reports the failure instead of logging it, so
// callers that need to know (2FA enrolment, settings test) can react.
func (t *TelegramClient) SendText(message string) error {
	url := fmt.Sprintf("%s/bot%s/sendMessage", telegramAPIBase(), t.BotToken)
	payload := map[string]string{"chat_id": t.ChatID, "text": message, "parse_mode": "HTML"}
	body, _ := json.Marshal(payload)
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("telegram api %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

func (t *TelegramClient) SendDocument(filename, caption string, data []byte) {
	url := fmt.Sprintf("%s/bot%s/sendDocument", telegramAPIBase(), t.BotToken)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("document", filename)
	if err != nil {
		return
	}
	fw.Write(data)
	mw.WriteField("chat_id", t.ChatID)
	if caption != "" {
		mw.WriteField("caption", caption)
		mw.WriteField("parse_mode", "HTML")
	}
	mw.Close()
	req, _ := http.NewRequest("POST", url, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		log.Printf("[Telegram] doc error %d: %s", resp.StatusCode, b)
	}
}
