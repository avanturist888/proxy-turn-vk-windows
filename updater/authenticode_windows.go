//go:build windows

package updater

import (
	"crypto/x509"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWintrust              = windows.NewLazySystemDLL("wintrust.dll")
	procProvDataFromState    = modWintrust.NewProc("WTHelperProvDataFromStateData")
	procGetProvSigner        = modWintrust.NewProc("WTHelperGetProvSignerFromChain")
	procGetProvCertFromChain = modWintrust.NewProc("WTHelperGetProvCertFromChain")
)

// Verify checks the embedded Authenticode signature of path with
// WinVerifyTrust: a valid chain to a trusted root, no revoked certificate, an
// intact file and, if the publisher is pinned, its certificate. Revocation uses
// cached data only, so an unreachable CA does not block an update.
func (v AuthenticodeVerifier) Verify(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	file := &windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: name,
	}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(file),
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_DISABLE_MD2_MD4,
	}
	verifyErr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	var pinErr error
	if verifyErr == nil && v.pinned() {
		var cert *x509.Certificate
		if cert, pinErr = signerCertificate(data.StateData); pinErr == nil {
			pinErr = v.checkPublisher(cert)
		}
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	switch {
	case verifyErr == nil:
		return pinErr
	case errors.Is(verifyErr, windows.Errno(windows.TRUST_E_NOSIGNATURE)),
		errors.Is(verifyErr, windows.Errno(windows.TRUST_E_SUBJECT_FORM_UNKNOWN)),
		errors.Is(verifyErr, windows.Errno(windows.TRUST_E_PROVIDER_UNKNOWN)):
		return ErrUnsigned
	default:
		return fmt.Errorf("invalid Authenticode signature: %w", verifyErr)
	}
}

// signerCertificate returns the certificate of the primary signer from the state
// of a successful WinVerifyTrust call: exactly the one it has verified, not one
// parsed from the file separately.
func signerCertificate(state windows.Handle) (*x509.Certificate, error) {
	for _, p := range []*windows.LazyProc{procProvDataFromState, procGetProvSigner, procGetProvCertFromChain} {
		if err := p.Find(); err != nil {
			return nil, err
		}
	}
	missing := errors.New("no signer certificate in the verified signature")
	prov, _, _ := procProvDataFromState.Call(uintptr(state))
	if prov == 0 {
		return nil, missing
	}
	signer, _, _ := procGetProvSigner.Call(prov, 0, 0, 0)
	if signer == 0 {
		return nil, missing
	}
	r, _, _ := procGetProvCertFromChain.Call(signer, 0)
	if r == 0 {
		return nil, missing
	}
	// Start of CRYPT_PROVIDER_CERT; the memory belongs to the state handle.
	cert := *(**struct {
		size uint32
		cert *windows.CertContext
	})(unsafe.Pointer(&r))
	if cert.cert == nil || cert.cert.EncodedCert == nil {
		return nil, missing
	}
	der := append([]byte(nil), unsafe.Slice(cert.cert.EncodedCert, cert.cert.Length)...)
	return x509.ParseCertificate(der)
}
