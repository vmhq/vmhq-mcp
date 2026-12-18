package ssh

import (
	"fmt"
	"os"
	"strings"

	gossh "golang.org/x/crypto/ssh"
)

type credentials struct {
	privateKey string
	passphrase string
	password   string
	missing    string
}

func resolveCredentials() credentials {
	inlineKey := os.Getenv("PROXMOX_SSH_KEY")
	keyPath := os.Getenv("PROXMOX_SSH_KEY_PATH")
	password := os.Getenv("PROXMOX_SSH_PASSWORD")
	passphrase := os.Getenv("PROXMOX_SSH_KEY_PASSPHRASE")

	if inlineKey != "" {
		if strings.Contains(inlineKey, `\n`) {
			inlineKey = strings.ReplaceAll(inlineKey, `\n`, "\n")
		}
		return credentials{privateKey: inlineKey, passphrase: passphrase}
	}
	if keyPath != "" {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return credentials{missing: fmt.Sprintf("PROXMOX_SSH_KEY_PATH could not be read: %v", err)}
		}
		return credentials{privateKey: string(raw), passphrase: passphrase}
	}
	if password != "" {
		return credentials{password: password}
	}
	return credentials{missing: "Set PROXMOX_SSH_KEY, PROXMOX_SSH_KEY_PATH or PROXMOX_SSH_PASSWORD to authenticate against the Proxmox node."}
}

func (creds credentials) authMethods() ([]gossh.AuthMethod, error) {
	var authMethods []gossh.AuthMethod
	if creds.privateKey != "" {
		var (
			signer gossh.Signer
			err    error
		)
		if creds.passphrase != "" {
			signer, err = gossh.ParsePrivateKeyWithPassphrase([]byte(creds.privateKey), []byte(creds.passphrase))
		} else {
			signer, err = gossh.ParsePrivateKey([]byte(creds.privateKey))
		}
		if err != nil {
			return nil, err
		}
		authMethods = append(authMethods, gossh.PublicKeys(signer))
	}
	if creds.password != "" {
		authMethods = append(authMethods, gossh.Password(creds.password))
	}

	return authMethods, nil
}
