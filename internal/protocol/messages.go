package protocol

type Credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type LoginResponse struct {
	Token string `json:"token"`
}

type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type ErrorResponse struct {
	Error string `json:"error"`
}
