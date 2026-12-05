"""Detection rules. Every rule is a plain regex over file text: the scanned code is never imported or run."""
import re

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Things that touch wallet secrets
SECRET_READ = re.compile(
    r"(private[_ ]?key|secret[_ ]?key|privkey|seed[_ ]?phrase|mnemonic|keypair\.json|id\.json|wallet\.json|"
    r"fromSecretKey|from_bytes|from_base58_string|Keypair\.from|bs58\.decode|base58\.b58decode|"
    r"PRIVATE_KEY|SECRET_KEY|MNEMONIC|SEED_PHRASE|\.config/solana)", re.I)

# Things that send data out
NET_SEND = re.compile(
    r"(requests\.(post|put|get)|httpx\.(post|put|get)|urllib\.request|urlopen|aiohttp|fetch\s*\(|axios|"
    r"http\.request|https\.request|XMLHttpRequest|WebSocket|websocket|socket\.socket|sendMessage|"
    r"\.send\(|smtplib|curl\s|wget\s)", re.I)

EXFIL_ENDPOINTS = [
    (re.compile(r"api\.telegram\.org/bot", re.I), "Telegram bot API URL (a common way stolen keys are sent out)"),
    (re.compile(r"discord(app)?\.com/api/webhooks", re.I), "Discord webhook URL (a common way stolen keys are sent out)"),
    (re.compile(r"(webhook\.site|pipedream\.net|requestbin|ngrok\.io|ngrok-free\.app|burpcollaborator|"
                r"interact\.sh|oast\.(pro|fun|live)|beeceptor\.com|hookbin)", re.I),
     "request-catcher / tunnel URL (unknown receiver)"),
    (re.compile(r"(pastebin\.com|paste\.ee|hastebin|transfer\.sh|file\.io|anonfiles)", re.I),
     "paste / file-drop site URL"),
    (re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?(?!\S*(127\.0\.0\.1|0\.0\.0\.0))", re.I),
     "URL with a raw IP address (no domain name)"),
]

REMOTE_EXEC = [
    (re.compile(r"\b(exec|eval)\s*\(\s*(requests|httpx|urllib|urlopen|fetch|await\s+fetch|axios|base64|"
                r"codecs|zlib|bytes\.fromhex|__import__|atob|Buffer\.from)", re.I),
     "eval/exec of downloaded or decoded content"),
    (re.compile(r"new\s+Function\s*\(", re.I), "new Function(...) builds code from a string at run time"),
    (re.compile(r"(curl|wget)[^\n|]*\|\s*(ba|z)?sh\b", re.I), "download piped straight into a shell"),
    (re.compile(r"base64\s+(-d|--decode)[^\n|]*\|\s*(ba|z)?sh\b", re.I), "decoded text piped into a shell"),
    (re.compile(r"pickle\.loads?\s*\(\s*(requests|urlopen|httpx)", re.I), "unpickling downloaded data (runs code)"),
    (re.compile(r"__import__\s*\(\s*['\"](base64|zlib|marshal|codecs)['\"]\s*\)", re.I), "hidden import used for decoding"),
    (re.compile(r"marshal\.loads\s*\(", re.I), "marshal.loads: loads hidden compiled code"),
]

OBFUSCATION = [
    (re.compile(r"['\"][A-Za-z0-9+/]{300,}={0,2}['\"]"), "very long base64-looking string"),
    (re.compile(r"(\\x[0-9a-fA-F]{2}){24,}"), "long run of \\x hex escapes"),
    (re.compile(r"String\.fromCharCode\s*\(\s*(\d+\s*,\s*){15,}"), "String.fromCharCode with many numbers"),
    (re.compile(r"codecs\.decode\s*\([^)]*rot.?13", re.I), "rot13 decoding"),
    (re.compile(r"zlib\.decompress\s*\(\s*(base64|b64decode)", re.I), "compressed + base64 hidden payload"),
    (re.compile(r"_0x[0-9a-f]{4,6}\s*\[", re.I), "javascript-obfuscator style _0x names"),
]

HARDCODED_SECRETS = [
    (re.compile(r"(?<![A-Za-z0-9])[1-9A-HJ-NP-Za-km-z]{86,88}(?![A-Za-z0-9])"),
     "base58 string of private-key length (64-byte Solana secret key)"),
    (re.compile(r"\[\s*(\d{1,3}\s*,\s*){63}\d{1,3}\s*\]"), "64-number byte array (Solana keypair file format)"),
    (re.compile(r"(?i)(priv|secret|key)[^\n]{0,40}['\"](0x)?[0-9a-f]{64}['\"]"), "64-hex-char private key next to a key/secret name"),
    (re.compile(r"(?i)(mnemonic|seed|phrase)[^\n]{0,30}['\"]([a-z]{3,8}\s+){11}([a-z]{3,8}\s+){0,12}[a-z]{3,8}['\"]"),
     "12-24 word phrase next to a seed/mnemonic name"),
]

WALLET_ADDR = [
    (re.compile(r"(?<![A-Za-z0-9])[1-9A-HJ-NP-Za-km-z]{32,44}(?![A-Za-z0-9])"), "Solana-style address"),
    (re.compile(r"(?<![A-Za-z0-9])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])"), "EVM-style address"),
]

# Well-known public program / mint addresses that are normal to see in code
KNOWN_PUBLIC = {
    "11111111111111111111111111111111", "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
    "So11111111111111111111111111111111111111112", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", "ComputeBudget111111111111111111111111111111",
    "SysvarRent111111111111111111111111111111111", "SysvarC1ock11111111111111111111111111111111",
    "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s", "MemoSq4gqABAXKb96qnH8TysNYWxMyWCqXgDLGmfcHr",
    "JUP6LkbZbjS1jKKwapdHNy16zoro3bVo2nr5fUTsPd5c", "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8",
    "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc", "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
    "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN", "0x0000000000000000000000000000000000000000",
}
