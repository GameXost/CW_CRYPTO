package protocol

import "time"

// лимит включает заголовок, шифротекст и тег
const MaxUploadBytes = 1 << 30

const TransferTimeout = time.Hour
