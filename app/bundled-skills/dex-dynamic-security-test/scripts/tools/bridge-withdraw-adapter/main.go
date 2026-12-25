package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
	"golang.org/x/crypto/sha3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type output struct {
	Kind             string      `json:"kind"`
	TxBytes          string      `json:"tx_bytes"`
	TxBytesHex       string      `json:"tx_bytes_hex"`
	TxHash           string      `json:"tx_hash"`
	SignHash         string      `json:"sign_hash"`
	Signature        string      `json:"signature"`
	Destination      string      `json:"destination"`
	Amount           string      `json:"amount"`
	DepositHash      string      `json:"deposit_hash,omitempty"`
	WithdrawSequence uint64      `json:"withdraw_sequence"`
	TxNonce          uint64      `json:"tx_nonce"`
	ExpiryAfter      int64       `json:"expiry_after"`
	Broadcast        *txResponse `json:"broadcast,omitempty"`
	Wait             *txResponse `json:"wait,omitempty"`
	WaitError        string      `json:"wait_error,omitempty"`
	Confirm          *logConfirm `json:"confirm,omitempty"`
	Error            string      `json:"error,omitempty"`
}

type txResponse struct {
	Code   uint32 `json:"code"`
	TxHash string `json:"tx_hash"`
	Log    string `json:"log,omitempty"`
}

type logConfirm struct {
	Confirmed bool   `json:"confirmed"`
	Path      string `json:"path"`
	Line      string `json:"line,omitempty"`
	Pattern   string `json:"pattern"`
}

func main() {
	var (
		kind        = flag.String("kind", "withdraw", "bridge tx kind: withdraw|deposit-finalize")
		keyHex      = flag.String("key", "", "secp256k1 private key hex")
		dest        = flag.String("destination", "", "withdraw destination address")
		amount      = flag.String("amount", "2", "withdraw amount")
		depositHash = flag.String("deposit-hash", "", "confirmed deposit hash for --kind deposit-finalize")
		seq         = flag.Uint64("withdraw-sequence", uint64(time.Now().Unix()), "MsgWithdraw nonce / withdrawSequence")
		txNonce     = flag.Uint64("tx-nonce", uint64(time.Now().UnixMilli()), "custom tx nonce")
		expiry      = flag.Int64("expiry-after", time.Now().Add(10*time.Minute).Unix(), "custom tx expiry unix seconds")
		chainID     = flag.Int64("eip712-chain-id", 31337, "EIP712 chain id")
		dexChain    = flag.String("dex-chain", "Testnet", "EIP712 dexChain field")
		domainName  = flag.String("domain-name", "SignTransaction", "EIP712 domain name")
		version     = flag.String("version", "1", "EIP712 domain version")
		verifying   = flag.String("verifying-contract", "0x0100000000000000000000000000000000000001", "EIP712 verifying contract")
		vault       = flag.String("vault", "", "optional raw address for custom tx vault field")
		signHash    = flag.String("sign-hash-mode", "eip712", "eip712|eip712-keccak|eip712-sha256|eip712-personal|eip712-hex-personal|sha256-unsigned|keccak-unsigned|ethhash-unsigned")
		signMode    = flag.Uint64("sign-mode", 2, "custom tx SignMode: 1=EIP712_JSON, 2=EIP712_HASH")
		grpcAddr    = flag.String("grpc", "127.0.0.1:9000", "DEX TX gRPC endpoint")
		queryGrpc   = flag.String("query-grpc", "", "DEX query gRPC endpoint; defaults to --grpc")
		broadcast   = flag.Bool("broadcast", false, "broadcast tx through cosmos.tx.v1beta1.Service/BroadcastTx")
		wait        = flag.Bool("wait", true, "wait for tx after broadcast")
		timeout     = flag.Duration("timeout", 20*time.Second, "gRPC dial and wait timeout")
		confirmLog  = flag.String("confirm-log", "", "optional dexd log path used to confirm withdraw processing")
	)
	flag.Parse()

	out, txBytes, err := buildBridgeTx(*kind, *keyHex, *dest, *amount, *depositHash, *seq, *txNonce, *expiry, *chainID, *dexChain, *domainName, *version, *verifying, *vault, *signHash, *signMode)
	if err != nil {
		writeError(out, err)
		os.Exit(2)
	}

	if *broadcast {
		confirmOffset := int64(0)
		if *confirmLog != "" {
			if info, err := os.Stat(*confirmLog); err == nil {
				confirmOffset = info.Size()
			}
		}

		addr := *grpcAddr
		res, err := broadcastTx(addr, txBytes, *timeout)
		if res != nil {
			out.Broadcast = res
		}
		if err != nil {
			writeError(out, err)
			os.Exit(1)
		}

		if *wait {
			waitAddr := *queryGrpc
			if waitAddr == "" {
				waitAddr = addr
			}
			res, err := waitTx(waitAddr, out.TxHash, *timeout)
			if res != nil {
				out.Wait = res
			}
			if err != nil {
				if res != nil {
					writeError(out, err)
					os.Exit(1)
				}
				appendWaitError(&out, err)
			}
		}

		if *confirmLog != "" && out.Kind == "withdraw" {
			confirm, err := waitLogConfirmation(*confirmLog, confirmOffset, out.Destination, out.WithdrawSequence, *timeout)
			if confirm != nil {
				out.Confirm = confirm
			}
			if err != nil {
				appendWaitError(&out, err)
			}
		}
	}

	writeJSON(out)
}

func buildBridgeTx(kind, keyHex, dest, amount, depositHash string, seq, txNonce uint64, expiry, chainID int64, dexChain, domainName, version, verifying, vault, signHash string, signMode uint64) (output, []byte, error) {
	kind = strings.TrimSpace(strings.ToLower(kind))
	out := output{
		Kind:             kind,
		Destination:      dest,
		Amount:           amount,
		DepositHash:      strings.TrimPrefix(strings.TrimSpace(depositHash), "0x"),
		WithdrawSequence: seq,
		TxNonce:          txNonce,
		ExpiryAfter:      expiry,
	}
	if keyHex == "" {
		return out, nil, fmt.Errorf("missing -key")
	}
	if kind == "withdraw" && dest == "" {
		return out, nil, fmt.Errorf("missing -destination for withdraw")
	}
	if kind == "deposit-finalize" && out.DepositHash == "" {
		return out, nil, fmt.Errorf("missing -deposit-hash for deposit-finalize")
	}
	if kind != "withdraw" && kind != "deposit-finalize" {
		return out, nil, fmt.Errorf("unknown -kind %q", kind)
	}

	key, err := crypto.HexToECDSA(strings.TrimPrefix(keyHex, "0x"))
	if err != nil {
		return out, nil, err
	}

	typedData, typeURL, msg := bridgeTypedData(kind, dest, amount, out.DepositHash, seq, txNonce, expiry, chainID, dexChain, domainName, version, verifying)
	if typeURL == "" {
		return out, nil, fmt.Errorf("unsupported bridge tx kind %q", kind)
	}

	any := append(fieldString(1, typeURL), fieldBytes(2, msg)...)
	ts := fieldVarint(1, uint64(expiry))
	single := fieldVarint(1, signMode)
	modeInfo := fieldBytes(1, single)

	tx := append(fieldBytes(1, any), fieldVarint(2, txNonce)...)
	tx = append(tx, fieldBytes(3, ts)...)
	if vault != "" {
		vaultBytes, err := hex.DecodeString(strings.TrimPrefix(vault, "0x"))
		if err != nil {
			return out, nil, err
		}
		tx = append(tx, fieldBytes(4, vaultBytes)...)
	}
	tx = append(tx, fieldBytes(5, modeInfo)...)

	hash, err := signingHash(signHash, typedData, tx)
	if err != nil {
		return out, nil, err
	}
	sig, err := crypto.Sign(hash, key)
	if err != nil {
		return out, nil, err
	}
	tx = append(tx, fieldBytes(6, sig)...)

	txHash := sha256.Sum256(tx)
	out.TxBytes = base64.StdEncoding.EncodeToString(tx)
	out.TxBytesHex = "0x" + hex.EncodeToString(tx)
	out.TxHash = strings.ToUpper(hex.EncodeToString(txHash[:]))
	out.SignHash = "0x" + hex.EncodeToString(hash)
	out.Signature = "0x" + hex.EncodeToString(sig)
	return out, tx, nil
}

func bridgeTypedData(kind, dest, amount, depositHash string, seq, txNonce uint64, expiry, chainID int64, dexChain, domainName, version, verifying string) (apitypes.TypedData, string, []byte) {
	cid := (*math.HexOrDecimal256)(big.NewInt(chainID))
	domain := apitypes.TypedDataDomain{
		Name:              domainName,
		Version:           version,
		ChainId:           cid,
		VerifyingContract: verifying,
	}

	switch kind {
	case "withdraw":
		typedData := apitypes.TypedData{
			Types: apitypes.Types{
				"EIP712Domain": {
					{Name: "name", Type: "string"},
					{Name: "version", Type: "string"},
					{Name: "chainId", Type: "uint256"},
					{Name: "verifyingContract", Type: "address"},
				},
				"Withdraw": {
					{Name: "dexChain", Type: "string"},
					{Name: "destination", Type: "address"},
					{Name: "amount", Type: "string"},
					{Name: "withdrawSequence", Type: "uint64"},
					{Name: "nonce", Type: "uint64"},
					{Name: "expiryAfter", Type: "uint64"},
				},
			},
			PrimaryType: "Withdraw",
			Domain:      domain,
			Message: apitypes.TypedDataMessage{
				"dexChain":         dexChain,
				"destination":      dest,
				"amount":           amount,
				"withdrawSequence": strconv.FormatUint(seq, 10),
				"nonce":            strconv.FormatUint(txNonce, 10),
				"expiryAfter":      strconv.FormatInt(expiry, 10),
			},
		}
		msg := append(fieldString(1, dest), fieldString(2, amount)...)
		msg = append(msg, fieldVarint(3, seq)...)
		return typedData, "/dex.bridge.v1.MsgWithdraw", msg
	case "deposit-finalize":
		typedData := apitypes.TypedData{
			Types: apitypes.Types{
				"EIP712Domain": {
					{Name: "name", Type: "string"},
					{Name: "version", Type: "string"},
					{Name: "chainId", Type: "uint256"},
					{Name: "verifyingContract", Type: "address"},
				},
				"DepositFinalize": {
					{Name: "dexChain", Type: "string"},
					{Name: "hash", Type: "string"},
					{Name: "nonce", Type: "uint64"},
					{Name: "expiryAfter", Type: "uint64"},
				},
			},
			PrimaryType: "DepositFinalize",
			Domain:      domain,
			Message: apitypes.TypedDataMessage{
				"dexChain":    dexChain,
				"hash":        depositHash,
				"nonce":       strconv.FormatUint(txNonce, 10),
				"expiryAfter": strconv.FormatInt(expiry, 10),
			},
		}
		msg := fieldString(1, depositHash)
		return typedData, "/dex.bridge.v1.MsgDepositFinalize", msg
	default:
		return apitypes.TypedData{}, "", nil
	}
}

func buildWithdrawTx(keyHex, dest, amount string, seq, txNonce uint64, expiry, chainID int64, dexChain, domainName, version, verifying, vault, signHash string, signMode uint64) (output, []byte, error) {
	return buildBridgeTx("withdraw", keyHex, dest, amount, "", seq, txNonce, expiry, chainID, dexChain, domainName, version, verifying, vault, signHash, signMode)
}

func broadcastTx(grpcAddr string, txBytes []byte, timeout time.Duration) (*txResponse, error) {
	conn, err := dial(grpcAddr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	client := txtypes.NewServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	res, err := client.BroadcastTx(ctx, &txtypes.BroadcastTxRequest{
		TxBytes: txBytes,
		Mode:    txtypes.BroadcastMode_BROADCAST_MODE_SYNC,
	})
	if err != nil {
		return nil, err
	}
	if res.TxResponse == nil {
		return nil, fmt.Errorf("broadcast returned empty tx response")
	}
	out := fromTxResponse(res.TxResponse)
	if res.TxResponse.Code != 0 {
		return out, fmt.Errorf("broadcast failed code=%d log=%s", res.TxResponse.Code, res.TxResponse.RawLog)
	}
	return out, nil
}

func waitTx(grpcAddr, hash string, timeout time.Duration) (*txResponse, error) {
	conn, err := dial(grpcAddr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	client := txtypes.NewServiceClient(conn)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		res, err := client.GetTx(ctx, &txtypes.GetTxRequest{Hash: hash})
		cancel()
		if err == nil && res.TxResponse != nil {
			out := fromTxResponse(res.TxResponse)
			if res.TxResponse.Code != 0 {
				return out, fmt.Errorf("tx failed code=%d log=%s", res.TxResponse.Code, res.TxResponse.RawLog)
			}
			return out, nil
		}
		time.Sleep(2 * time.Second)
	}
	return nil, fmt.Errorf("timed out waiting for tx %s", hash)
}

func dial(grpcAddr string, timeout time.Duration) (*grpc.ClientConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return grpc.DialContext(ctx, grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
}

func fromTxResponse(res *sdk.TxResponse) *txResponse {
	return &txResponse{
		Code:   res.Code,
		TxHash: res.TxHash,
		Log:    res.RawLog,
	}
}

func appendWaitError(out *output, err error) {
	if out.WaitError != "" {
		out.WaitError += "; "
	}
	out.WaitError += err.Error()
}

func waitLogConfirmation(path string, offset int64, destination string, seq uint64, timeout time.Duration) (*logConfirm, error) {
	pattern := fmt.Sprintf("withdraw destination=%s nonce=%d", destination, seq)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		line, err := findLogLine(path, offset, destination, seq)
		if err == nil && line != "" {
			return &logConfirm{
				Confirmed: true,
				Path:      path,
				Line:      line,
				Pattern:   pattern,
			}, nil
		}
		time.Sleep(2 * time.Second)
	}
	return &logConfirm{
		Confirmed: false,
		Path:      path,
		Pattern:   pattern,
	}, fmt.Errorf("timed out waiting for log confirmation %s in %s", pattern, path)
}

func findLogLine(path string, offset int64, destination string, seq uint64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, 0); err != nil {
			return "", err
		}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	seqNeedle := fmt.Sprintf("\"nonce\":%d", seq)
	for _, line := range strings.Split(string(data), "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "withdraw") &&
			strings.Contains(line, destination) &&
			strings.Contains(line, seqNeedle) {
			return line, nil
		}
	}
	return "", fmt.Errorf("not found")
}

func writeError(out output, err error) {
	out.Error = err.Error()
	writeJSON(out)
}

func writeJSON(out output) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

func fieldString(num int, s string) []byte {
	return fieldBytes(num, []byte(s))
}

func fieldBytes(num int, b []byte) []byte {
	out := fieldKey(num, 2)
	out = append(out, varint(uint64(len(b)))...)
	return append(out, b...)
}

func fieldVarint(num int, v uint64) []byte {
	out := fieldKey(num, 0)
	return append(out, varint(v)...)
}

func fieldKey(num int, wire int) []byte {
	return varint(uint64(num<<3 | wire))
}

func varint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func signingHash(mode string, typedData apitypes.TypedData, unsignedTx []byte) ([]byte, error) {
	eip712Hash, _, err := apitypes.TypedDataAndHash(typedData)
	if err != nil {
		return nil, err
	}

	switch mode {
	case "eip712":
		return eip712Hash, nil
	case "eip712-keccak":
		return keccak(eip712Hash), nil
	case "eip712-sha256":
		return sha256Bytes(eip712Hash), nil
	case "eip712-personal":
		return accounts.TextHash(eip712Hash), nil
	case "eip712-hex-personal":
		return accounts.TextHash([]byte("0x" + hex.EncodeToString(eip712Hash))), nil
	case "sha256-unsigned":
		return sha256Bytes(unsignedTx), nil
	case "keccak-unsigned":
		return keccak(unsignedTx), nil
	case "ethhash-unsigned":
		return accounts.TextHash(unsignedTx), nil
	default:
		return nil, fmt.Errorf("unknown sign-hash-mode %q", mode)
	}
}

func sha256Bytes(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func keccak(b []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(b)
	return h.Sum(nil)
}
