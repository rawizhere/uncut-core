package links

import "github.com/skip2/go-qrcode"

// RenderASCIIQR renders content as a compact terminal ASCII QR code.
func RenderASCIIQR(content string) (string, error) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	return qr.ToSmallString(false), nil
}
