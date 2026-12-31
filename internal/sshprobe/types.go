package sshprobe

type Algorithms struct {
	Kex                     []string `json:"kex"`
	ServerHostKey           []string `json:"server_host_key"`
	CiphersClientServer     []string `json:"ciphers_client_server"`
	CiphersServerClient     []string `json:"ciphers_server_client"`
	MACsClientServer        []string `json:"macs_client_server"`
	MACsServerClient        []string `json:"macs_server_client"`
	CompressionClientServer []string `json:"compression_client_server"`
	CompressionServerClient []string `json:"compression_server_client"`
	LanguagesClientServer   []string `json:"languages_client_server,omitempty"`
	LanguagesServerClient   []string `json:"languages_server_client,omitempty"`
}

type HostKey struct {
	Type   string `json:"type"`
	SHA256 string `json:"sha256"`
	MD5    string `json:"md5"`
}

type Result struct {
	Banner       string     `json:"banner"`
	Algorithms   Algorithms `json:"algorithms"`
	HostKeys     []HostKey  `json:"host_keys,omitempty"`
	HostKeyError string     `json:"host_key_error,omitempty"`
}
