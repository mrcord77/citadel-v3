//go:build linux

package main

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type importTransport struct {
	kem               hpke.KEM
	suite             string
	encapsulationSize int
}

func importTransportFor(algorithm string) (importTransport, error) {
	switch algorithm {
	case "xwing":
		return importTransport{hpke.MLKEM768X25519(), "HPKE-X-Wing-HKDF-SHA256-AES-256-GCM", 1120}, nil
	case "ml-kem-768":
		return importTransport{hpke.MLKEM768(), "HPKE-ML-KEM-768-HKDF-SHA256-AES-256-GCM", 1088}, nil
	case "ml-kem-1024":
		return importTransport{hpke.MLKEM1024(), "HPKE-ML-KEM-1024-HKDF-SHA256-AES-256-GCM", 1568}, nil
	case "hqc-1-v5.1":
		if _, enabled := algorithms[algorithm]; enabled {
			return importTransport{hpke.MLKEM768X25519(), "HPKE-X-Wing-HKDF-SHA256-AES-256-GCM", 1120}, nil
		}
		return importTransport{}, errors.New("HQC import requires the opt-in HQC provider")
	default:
		return importTransport{}, errors.New("unsupported imported key algorithm")
	}
}

type importPublic struct {
	Format    string         `json:"format"`
	Suite     string         `json:"suite"`
	JobID     string         `json:"job_id"`
	Algorithm string         `json:"algorithm"`
	Version   string         `json:"version"`
	Context   []byte         `json:"context"`
	PublicKey []byte         `json:"public_key"`
	Custody   *importCustody `json:"custody,omitempty"`
}

type importCustody struct {
	Profile   string `json:"profile"`
	WitnessID string `json:"witness_id"`
}

func importCustodyFor(profile, witness string) (*importCustody, error) {
	if profile == "" {
		return nil, nil
	}
	if profile != "guarded" && profile != "release" {
		return nil, errors.New("unsupported import custody profile")
	}
	id, err := readWitness(witness)
	if err != nil {
		return nil, err
	}
	custody := &importCustody{profile, id}
	return custody, validateImportCustody(custody)
}

func validateImportCustody(custody *importCustody) error {
	if custody == nil {
		return nil
	}
	id, err := hex.DecodeString(custody.WitnessID)
	if (custody.Profile != "guarded" && custody.Profile != "release") || err != nil || len(id) != 32 || hex.EncodeToString(id) != custody.WitnessID {
		return errors.New("invalid import custody binding")
	}
	return nil
}

type importPrivate struct {
	Public importPublic `json:"public"`
	Seed   []byte       `json:"seed"`
}

type importEnvelope struct {
	Format  string `json:"format"`
	JobID   string `json:"job_id"`
	Wrapped []byte `json:"wrapped"`
}

func importRead(path string, limit int64, private bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (private && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("expected regular file with owner-private secret permissions")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("import input exceeds size limit")
	}
	return data, nil
}

func importJSON(path string, value any, private bool) error {
	data, err := importRead(path, 32768, private)
	if err != nil {
		return err
	}
	defer clear(data)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(value); err != nil {
		return errors.New("invalid import JSON")
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing import JSON")
	}
	return nil
}

// Use a same-directory private staging file and a no-replace rename so retries
// cannot overwrite either an existing credential or an earlier wrapping job.
func importWrite(path string, data []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	f, err := os.CreateTemp(directory, ".import-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	d, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func importWriteJSON(path string, value any, mode os.FileMode) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(data)
	return importWrite(path, append(data, '\n'), mode)
}

func importValidatePublic(job importPublic) error {
	if err := validateImportCustody(job.Custody); err != nil {
		return err
	}
	transport, err := importTransportFor(job.Algorithm)
	if err != nil {
		return err
	}
	if job.Format != "citadel-import-job-v1" || job.Suite != transport.suite {
		return errors.New("unsupported import job format or suite")
	}
	if _, enabled := algorithms[job.Algorithm]; !enabled {
		return errors.New("unsupported imported key algorithm")
	}
	if !validID(job.Version) || !strings.HasPrefix(job.Version, job.Algorithm+"-") {
		return errors.New("invalid approved imported key version")
	}
	id, err := hex.DecodeString(job.JobID)
	if err != nil || len(id) != 32 || hex.EncodeToString(id) != job.JobID {
		return errors.New("invalid import job ID")
	}
	if len(job.Context) == 0 || len(job.Context) > 4096 {
		return errors.New("invalid import destination context")
	}
	_, err = transport.kem.NewPublicKey(job.PublicKey)
	return err
}

func importInfo(job importPublic) []byte {
	data, _ := json.Marshal(job)
	return append([]byte("Citadel customer seed import v1\x00"), data...)
}

func importSeedVersion(algorithm string, seed []byte) (string, error) {
	scheme, ok := algorithms[algorithm]
	if !ok || len(seed) != scheme.seedSize {
		return "", errors.New("invalid raw imported seed length")
	}
	public, _, err := scheme.derive(seed)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(public)
	return algorithm + "-" + hex.EncodeToString(digest[:]), nil
}

func importCreate(algorithm, version, contextPath, privatePath, publicPath string) error {
	return importCreateWithCustody(algorithm, version, contextPath, privatePath, publicPath, nil)
}

func importCreateWithCustody(algorithm, version, contextPath, privatePath, publicPath string, custody *importCustody) error {
	context, err := importRead(contextPath, 4096, false)
	if err != nil {
		return err
	}
	transport, err := importTransportFor(algorithm)
	if err != nil {
		return err
	}
	key, err := transport.kem.GenerateKey()
	if err != nil {
		return err
	}
	seed, err := key.Bytes()
	if err != nil {
		return err
	}
	defer clear(seed)
	id := make([]byte, 32)
	if _, err = rand.Read(id); err != nil {
		return err
	}
	job := importPublic{"citadel-import-job-v1", transport.suite, hex.EncodeToString(id), algorithm, version, context, key.PublicKey().Bytes(), custody}
	if err = importValidatePublic(job); err != nil {
		return err
	}
	if err = importWriteJSON(privatePath, importPrivate{job, seed}, 0400); err != nil {
		return err
	}
	return importWriteJSON(publicPath, job, 0644)
}

func importWrap(jobPath, seedPath, envelopePath, approvedDigest string) error {
	data, err := importRead(jobPath, 32768, false)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	if approvedDigest != hex.EncodeToString(digest[:]) {
		return errors.New("import job differs from approved descriptor fingerprint")
	}
	var job importPublic
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&job); err != nil {
		return errors.New("invalid import job JSON")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("trailing import job JSON")
	}
	if err := importValidatePublic(job); err != nil {
		return err
	}
	seed, err := importRead(seedPath, int64(algorithms[job.Algorithm].seedSize), true)
	if err != nil {
		return err
	}
	defer clear(seed)
	version, err := importSeedVersion(job.Algorithm, seed)
	if err != nil {
		return err
	}
	if version != job.Version {
		return errors.New("customer seed differs from approved imported key")
	}
	transport, err := importTransportFor(job.Algorithm)
	if err != nil {
		return err
	}
	public, err := transport.kem.NewPublicKey(job.PublicKey)
	if err != nil {
		return err
	}
	wrapped, err := hpke.Seal(public, hpke.HKDFSHA256(), hpke.AES256GCM(), importInfo(job), seed)
	if err != nil {
		return err
	}
	return importWriteJSON(envelopePath, importEnvelope{"citadel-wrapped-seed-v1", job.JobID, wrapped}, 0600)
}

func importUnwrap(privatePath, envelopePath, contextPath, version, credentialPath string) error {
	return importUnwrapWithCustody(privatePath, envelopePath, contextPath, version, credentialPath, nil)
}

func importUnwrapWithCustody(privatePath, envelopePath, contextPath, version, credentialPath string, custody *importCustody) error {
	var secret importPrivate
	if err := importJSON(privatePath, &secret, true); err != nil {
		return err
	}
	defer clear(secret.Seed)
	if err := importValidatePublic(secret.Public); err != nil {
		return err
	}
	if err := validateImportCustody(custody); err != nil {
		return err
	}
	if (secret.Public.Custody == nil) != (custody == nil) || (custody != nil && *secret.Public.Custody != *custody) {
		return errors.New("import custody differs from approved job")
	}
	context, err := importRead(contextPath, 4096, false)
	if err != nil {
		return err
	}
	if !bytes.Equal(context, secret.Public.Context) || version != secret.Public.Version {
		return errors.New("import destination or approved key differs from job")
	}
	transport, err := importTransportFor(secret.Public.Algorithm)
	if err != nil {
		return err
	}
	key, err := transport.kem.NewPrivateKey(secret.Seed)
	if err != nil {
		return errors.New("invalid import wrapping credential")
	}
	if !bytes.Equal(key.PublicKey().Bytes(), secret.Public.PublicKey) {
		return errors.New("import wrapping credential differs from job")
	}
	var envelope importEnvelope
	if err = importJSON(envelopePath, &envelope, false); err != nil {
		return err
	}
	if envelope.Format != "citadel-wrapped-seed-v1" || envelope.JobID != secret.Public.JobID {
		return errors.New("wrapped seed belongs to a different import job")
	}
	expectedSize := transport.encapsulationSize + 16 + algorithms[secret.Public.Algorithm].seedSize
	if len(envelope.Wrapped) != expectedSize {
		return errors.New("invalid wrapped seed length")
	}
	seed, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), importInfo(secret.Public), envelope.Wrapped)
	if err != nil {
		return errors.New("wrapped seed authentication failed")
	}
	defer clear(seed)
	actual, err := importSeedVersion(secret.Public.Algorithm, seed)
	if err != nil {
		return err
	}
	if actual != version {
		return errors.New("unwrapped seed differs from approved imported key")
	}
	seedBinding := ""
	if custody != nil {
		seedBinding = custody.WitnessID
		if custody.Profile == "release" {
			seedBinding = "release-v1:" + seedBinding
		}
	}
	credential := append([]byte(seedPrefix(secret.Public.Algorithm, seedBinding)), seed...)
	defer clear(credential)
	return importWrite(credentialPath, credential, 0400)
}

func importCommand(args []string) (bool, error) {
	if len(args) == 0 || !strings.HasPrefix(args[0], "import-") {
		return false, nil
	}
	var custody *importCustody
	for _, profile := range []string{"guarded", "release"} {
		suffix := "-" + profile
		if args[0] == "import-job-create"+suffix || args[0] == "import-unwrap"+suffix {
			if len(args) != 7 {
				return true, errors.New("custody import command requires witness directory as last argument")
			}
			var err error
			custody, err = importCustodyFor(profile, args[6])
			if err != nil {
				return true, err
			}
			args = append([]string(nil), args[:6]...)
			args[0] = strings.TrimSuffix(args[0], suffix)
			break
		}
	}
	switch {
	case args[0] == "import-job-create" && len(args) == 6:
		return true, importCreateWithCustody(args[1], args[2], args[3], args[4], args[5], custody)
	case args[0] == "import-wrap" && len(args) == 5:
		return true, importWrap(args[1], args[2], args[3], args[4])
	case args[0] == "import-unwrap" && len(args) == 6:
		return true, importUnwrapWithCustody(args[1], args[2], args[3], args[4], args[5], custody)
	default:
		return true, fmt.Errorf("usage: import-job-create ALGORITHM EXPECTED_VERSION CONTEXT PRIVATE PUBLIC | import-wrap PUBLIC RAW_SEED ENVELOPE APPROVED_JOB_SHA256 | import-unwrap PRIVATE ENVELOPE CONTEXT EXPECTED_VERSION CREDENTIAL")
	}
}
