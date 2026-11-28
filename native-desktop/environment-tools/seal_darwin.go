//go:build darwin

package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os/exec"
	"strings"
	"time"
)

func keychainAccount(root string) string {
	s := sha256.Sum256([]byte(root))
	return hex.EncodeToString(s[:16])
}
func keychainKey(root string, create bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	account := keychainAccount(root)
	c := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-a", account, "-s", "com.hongai.environment.mcp-privacy", "-w")
	out, lookupError := c.Output()
	if lookupError == nil {
		key, e := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
		if e == nil && len(key) == 32 {
			return key, nil
		}
		return nil, errors.New("KEYCHAIN_KEY_INVALID")
	}
	if ctx.Err() != nil {
		return nil, errors.New("KEYCHAIN_ACCESS_TIMED_OUT")
	}
	// security exits with errSecItemNotFound's low byte (44). A locked,
	// cancelled or denied lookup must never authorize creating a replacement
	// key: the existing ciphertext must remain bound to the original key.
	if !keychainLookupWasNotFound(lookupError) {
		return nil, errors.New("KEYCHAIN_ACCESS_NOT_AUTHORIZED_OR_UNAVAILABLE")
	}
	if !create {
		return nil, errors.New("KEYCHAIN_KEY_UNAVAILABLE")
	}
	key := make([]byte, 32)
	if _, e := rand.Read(key); e != nil {
		return nil, e
	}
	// Secret passes through a private stdin pipe, not the process argument list.
	command := "add-generic-password -a " + account + " -s com.hongai.environment.mcp-privacy -w " + base64.StdEncoding.EncodeToString(key) + "\n"
	c = exec.CommandContext(ctx, "/usr/bin/security", "-i")
	c.Stdin = strings.NewReader(command)
	if e := c.Run(); e != nil {
		return nil, errors.New("KEYCHAIN_CREATE_FAILED")
	}
	stored, e := keychainKey(root, false)
	if e != nil || string(stored) != string(key) {
		return nil, errors.New("KEYCHAIN_CONFIRM_FAILED")
	}
	return key, nil
}

func keychainLookupWasNotFound(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 44
}
func platformSeal(data []byte, root string) ([]byte, error) {
	key, e := keychainKey(root, true)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	g, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	nonce := make([]byte, g.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return nil, e
	}
	return g.Seal(nonce, nonce, data, []byte("HONGAI-MCP-V1|"+root)), nil
}
func platformOpen(data []byte, root string) ([]byte, error) {
	key, e := keychainKey(root, false)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	g, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	if len(data) < g.NonceSize() {
		return nil, errors.New("SEALED_PAYLOAD_TRUNCATED")
	}
	out, e := g.Open(nil, data[:g.NonceSize()], data[g.NonceSize():], []byte("HONGAI-MCP-V1|"+root))
	if e != nil {
		return nil, errors.New("SEALED_PAYLOAD_REJECTED")
	}
	return out, nil
}
