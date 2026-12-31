package sshprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const clientBanner = "SSH-2.0-sshmack_1.0"

func Probe(ctx context.Context, address string, timeout time.Duration) (Result, error) {
	return ProbeWithProgress(ctx, address, timeout, nil)
}

func ProbeWithProgress(ctx context.Context, address string, timeout time.Duration, phase func(string)) (Result, error) {
	var result Result
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	reportPhase(phase, "banner-kex")
	banner, algos, err := probeKexInit(ctx, address, timeout)
	result.Banner = banner
	result.Algorithms = algos
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return result, err
	}

	reportPhase(phase, "hostkey")
	hostKeys, hostKeyErr := probeHostKey(ctx, address, timeout)
	if len(hostKeys) > 0 {
		result.HostKeys = hostKeys
	}
	if hostKeyErr != nil {
		result.HostKeyError = hostKeyErr.Error()
	}
	return result, nil
}

func reportPhase(phase func(string), name string) {
	if phase != nil {
		phase(name)
	}
}

func probeKexInit(ctx context.Context, address string, timeout time.Duration) (string, Algorithms, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", Algorithms{}, err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return "", Algorithms{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	reader := bufio.NewReader(conn)
	banner, err := readSSHBanner(reader)
	if err != nil {
		return "", Algorithms{}, err
	}
	if _, err := io.WriteString(conn, clientBanner+"\r\n"); err != nil {
		return banner, Algorithms{}, err
	}

	packet, err := readPacket(reader)
	if err != nil {
		return banner, Algorithms{}, err
	}
	algos, err := parseKexInit(packet)
	if err != nil {
		return banner, Algorithms{}, err
	}
	return banner, algos, nil
}

func readSSHBanner(reader *bufio.Reader) (string, error) {
	for i := 0; i < 20; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			return line, nil
		}
	}
	return "", fmt.Errorf("no SSH banner received")
}

func readPacket(reader *bufio.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(reader, hdr[:]); err != nil {
		return nil, err
	}
	packetLength := binary.BigEndian.Uint32(hdr[0:4])
	paddingLength := int(hdr[4])
	if packetLength < 2 || packetLength > 256*1024 {
		return nil, fmt.Errorf("invalid SSH packet length %d", packetLength)
	}
	rest := make([]byte, int(packetLength)-1)
	if _, err := io.ReadFull(reader, rest); err != nil {
		return nil, err
	}
	payloadLength := int(packetLength) - paddingLength - 1
	if payloadLength <= 0 || payloadLength > len(rest) {
		return nil, fmt.Errorf("invalid SSH packet padding")
	}
	return rest[:payloadLength], nil
}

func parseKexInit(payload []byte) (Algorithms, error) {
	if len(payload) < 18 || payload[0] != 20 {
		return Algorithms{}, fmt.Errorf("expected SSH_MSG_KEXINIT")
	}
	r := bytes.NewReader(payload[17:])

	lists := make([][]string, 10)
	for i := range lists {
		names, err := readNameList(r)
		if err != nil {
			return Algorithms{}, err
		}
		lists[i] = names
	}

	return Algorithms{
		Kex:                     lists[0],
		ServerHostKey:           lists[1],
		CiphersClientServer:     lists[2],
		CiphersServerClient:     lists[3],
		MACsClientServer:        lists[4],
		MACsServerClient:        lists[5],
		CompressionClientServer: lists[6],
		CompressionServerClient: lists[7],
		LanguagesClientServer:   lists[8],
		LanguagesServerClient:   lists[9],
	}, nil
}

func readNameList(r *bytes.Reader) ([]string, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n > uint32(r.Len()) {
		return nil, fmt.Errorf("invalid name-list length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	if len(buf) == 0 {
		return nil, nil
	}
	return strings.Split(string(buf), ","), nil
}

func probeHostKey(ctx context.Context, address string, timeout time.Duration) ([]HostKey, error) {
	var keys []HostKey
	callback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		keys = append(keys, HostKey{
			Type:   key.Type(),
			SHA256: ssh.FingerprintSHA256(key),
			MD5:    fingerprintMD5(key),
		})
		return nil
	}
	cfg := &ssh.ClientConfig{
		User:            "sshmack",
		Auth:            []ssh.AuthMethod{},
		HostKeyCallback: callback,
		Timeout:         timeout,
		ClientVersion:   clientBanner,
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	client, _, _, err := ssh.NewClientConn(conn, address, cfg)
	if client != nil {
		_ = client.Close()
	}
	if len(keys) > 0 {
		return dedupeKeys(keys), nil
	}
	if err == nil {
		err = fmt.Errorf("server did not provide a host key")
	}
	return nil, err
}

func fingerprintMD5(key ssh.PublicKey) string {
	sum := md5.Sum(key.Marshal())
	hexed := hex.EncodeToString(sum[:])
	var parts []string
	for i := 0; i < len(hexed); i += 2 {
		parts = append(parts, hexed[i:i+2])
	}
	return "MD5:" + strings.Join(parts, ":")
}

func dedupeKeys(keys []HostKey) []HostKey {
	seen := make(map[string]bool)
	var out []HostKey
	for _, key := range keys {
		id := key.Type + "|" + key.SHA256
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, key)
	}
	return out
}
