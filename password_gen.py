import secrets, string, random, hashlib, base64, re, math, uuid

LOW, UP, DIG = string.ascii_lowercase, string.ascii_uppercase, string.digits
SYM = "!@#$%^&*()-_=+[]{};:,<>?/|~"
AMBIG = set("Il1O0o")
_sys = random.SystemRandom()

METHODS = [
    ("Классический", "classic"), ("Только буквы", "letters_only"),
    ("Только цифры", "digits_only"), ("Произносимый", "pronounceable"),
    ("Мнемонический", "mnemonic"), ("Словарный", "dictionary_based"),
    ("PIN-код", "pin"), ("HEX", "hex_password"),
    ("Base64", "base64_password"), ("UUID-стиль", "uuid_style"),
    ("Без неоднозначных", "no_ambiguous"), ("Гарантия типов", "guaranteed_types"),
    ("По шаблону", "patterned"), ("Из даты", "from_date"),
    ("По инициалам", "from_initials"), ("Leet speak", "leet_speak"),
    ("Хэш-пароль", "hash_based"), ("Чередование", "alternating"),
    ("Палиндром", "palindrome_style"), ("Passphrase", "passphrase"),
    ("🔥 2^256 Base64", "entropy_256"),
    ("🔥 2^256 Alnum", "entropy_256_alnum"),
    ("🔥 2^256 Strict", "entropy_256_strict"),
]
FIXED_LEN = {"entropy_256", "entropy_256_alnum", "entropy_256_strict"}
FIXED_DIG = {"entropy_256", "entropy_256_alnum", "entropy_256_strict"}

class Gen:
    def _shuffle(self, chars):
        _sys.shuffle(chars)
        return ''.join(chars)
    def _digits(self, n):
        return [secrets.choice(DIG) for _ in range(n)]
    def _force_digits(self, pwd, n=8):
        p = list(pwd)
        dig_idx = [i for i, c in enumerate(p) if c.isdigit()]
        if len(dig_idx) > n:
            _sys.shuffle(dig_idx)
            for i in dig_idx[n:]:
                p[i] = secrets.choice(LOW + UP)
            dig_idx = dig_idx[:n]
        need = n - len(dig_idx)
        if need > 0:
            non_dig = [i for i, c in enumerate(p) if not c.isdigit()]
            _sys.shuffle(non_dig)
            if len(non_dig) < need:
                need = len(non_dig)
            for i in non_dig[:need]:
                p[i] = secrets.choice(DIG)
        return ''.join(p)
    def _gen(self, length, alphabet, n_dig=8, force=True):
        if not force:
            return ''.join(secrets.choice(alphabet) for _ in range(length))
        n_dig = min(n_dig, length)
        rest = [secrets.choice(alphabet) for _ in range(length - n_dig)]
        return self._shuffle(self._digits(n_dig) + rest)
    def _trim_pad(self, base, length, alphabet, n_dig=8, force=True):
        base = list(base)
        if len(base) > length:
            base = base[:length]
        elif len(base) < length:
            base += [secrets.choice(alphabet) for _ in range(length - len(base))]
        s = ''.join(base)
        return self._force_digits(s, n_dig) if force else s
    def classic(self, l=20, n=8, f=True):      return self._gen(l, LOW + UP + SYM, n, f)
    def letters_only(self, l=20, n=8, f=True): return self._gen(l, LOW + UP, n, f)
    def digits_only(self, l=20, n=8, f=True):
        length = max(l, n) if f else l
        return ''.join(secrets.choice(DIG) for _ in range(length))
    def no_ambiguous(self, l=20, n=8, f=True):
        safe = ''.join(c for c in LOW + UP + SYM if c not in AMBIG)
        safe_dig = ''.join(c for c in DIG if c not in AMBIG)
        if not f:
            return ''.join(secrets.choice(safe + safe_dig) for _ in range(l))
        n = min(n, l)
        return self._shuffle([secrets.choice(safe_dig) for _ in range(n)] + [secrets.choice(safe) for _ in range(l - n)])
    def guaranteed_types(self, l=20, n=8, f=True):
        if l < 3: raise ValueError("guaranteed_types требует l >= 3")
        if l < n + 3: n = max(0, l - 3)
        base = [secrets.choice(LOW), secrets.choice(UP), secrets.choice(SYM)]
        rest = self._digits(n) + [secrets.choice(LOW + UP + DIG + SYM) for _ in range(max(0, l - n - 3))]
        return self._shuffle(base + rest)
    def pronounceable(self, l=20, n=8, f=True):
        c, v = "bcdfghjklmnpqrstvwxyz", "aeiou"
        n = min(n, l) if f else 0
        syllables = max(2, (l - n) // 2)
        w = ''.join(secrets.choice(c) + secrets.choice(v) for _ in range(syllables)).capitalize()
        return self._trim_pad(w, l, LOW + UP, n, f)
    def mnemonic(self, l=20, n=8, f=True):
        w = re.findall(r'\w+', "Мой первый компьютер был куплен в 2005")
        base = ''.join(x[0].upper() if i % 2 == 0 else x[0] for i, x in enumerate(w))
        return self._trim_pad(base, l, LOW + UP, n, f)
    def dictionary_based(self, l=20, n=8, f=True):
        words = ["Sun", "Moon", "Star", "Tiger", "Cloud", "River", "Fire", "Wolf"]
        base = secrets.choice(words).capitalize() + secrets.choice(SYM)
        return self._trim_pad(base, l, LOW + UP + SYM + DIG, n, f)
    def pin(self, l=20, n=8, f=True):
        length = max(l, n) if f else l
        return ''.join(secrets.choice(DIG) for _ in range(length))
    def hex_password(self, l=32, n=8, f=True):
        pwd = secrets.token_hex(max(1, (l + 1) // 2))[:l]
        return self._force_digits(pwd, min(n, l)) if f else pwd
    def base64_password(self, l=32, n=8, f=True):
        bytes_needed = max(1, (l * 3) // 4 + 1)
        pwd = base64.urlsafe_b64encode(secrets.token_bytes(bytes_needed)).decode().rstrip("=")[:l]
        return self._force_digits(pwd, min(n, l)) if f else pwd
    def uuid_style(self, l=20, n=8, f=True):
        return self._trim_pad(uuid.uuid4().hex, l, LOW + UP + DIG, n, f)
    def patterned(self, l=20, n=8, f=True):
        n = min(n, max(0, l - 2)) if f else 0
        tpl = "#" * n + "".join("@" if i % 2 == 0 else "*" for i in range(l - n))
        return ''.join(secrets.choice(DIG) if c == '#' else secrets.choice(LOW + UP) if c == '@' else secrets.choice(SYM) for c in tpl)
    def from_date(self, l=20, n=8, f=True):
        return self._trim_pad("Ivan15081990" + secrets.choice(SYM), l, LOW + UP + SYM + DIG, n, f)
    def from_initials(self, l=20, n=8, f=True):
        return self._trim_pad("IVP1990" + secrets.choice(SYM), l, LOW + UP + SYM + DIG, n, f)
    def leet_speak(self, l=20, n=8, f=True):
        t = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7'}
        base = ''.join(t.get(c, c) for c in "password")
        return self._trim_pad(base, l, LOW + UP + DIG, n, f)
    def hash_based(self, l=32, n=8, f=True):
        for _ in range(100):
            salt = secrets.token_bytes(16)
            h = hashlib.sha256(salt + b"master_key").hexdigest()
            pwd = (h * ((l // len(h)) + 1))[:l]
            if not f or sum(c.isdigit() for c in pwd) >= n:
                return self._force_digits(pwd, min(n, l)) if f else pwd
        raise RuntimeError(f"hash_based: не удалось получить ≥{n} цифр")
    def alternating(self, l=20, n=8, f=True):
        n = min(n, l) if f else 0
        return self._shuffle(self._digits(n) + [secrets.choice([LOW, UP, SYM][i % 3]) for i in range(l - n)])
    def palindrome_style(self, l=20, n=8, f=True):
        half = l // 2
        part = ''.join(secrets.choice(LOW + UP + DIG) for _ in range(half))
        center = secrets.choice(LOW + UP) if l % 2 else ''
        pwd = part + center + part[::-1]
        return self._force_digits(pwd, min(n, l)) if f else pwd
    def passphrase(self, l=20, n=8, f=True):
        words = ["correct", "horse", "battery", "staple", "coffee", "mountain", "purple", "rocket"]
        base = "-".join(secrets.choice(words) for _ in range(4))
        return self._trim_pad(base, l, LOW + UP + DIG, n, f)
    def entropy_256(self, l=20, n=8, f=True):
        return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    def entropy_256_alnum(self, l=20, n=8, f=True):
        if n != 8: raise ValueError("entropy_256_alnum фиксирует ровно 8 цифр")
        return self._shuffle(self._digits(8) + [secrets.choice(LOW + UP) for _ in range(36)])
    def entropy_256_strict(self, l=44, n=8, f=True):
        if not (0 <= n <= 43): raise ValueError(f"n должно быть в [0, 43]")
        p = math.comb(43, n) * (10/64)**n * (54/64)**(43 - n)
        limit = min(max(1000, int(5 / p)), 100_000)
        for _ in range(limit):
            raw = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
            if sum(c.isdigit() for c in raw) == n:
                return raw
        raise RuntimeError(f"n={n} недостижим")
    def entropy_bits(self, pwd, method=None):
        if not pwd: return 0
        if method == "entropy_256": return 256.0
        if method == "entropy_256_alnum": return round(8 * math.log2(10) + 36 * math.log2(52), 2)
        if method == "entropy_256_strict":
            n = sum(c.isdigit() for c in pwd)
            lc = math.lgamma(44) - math.lgamma(n + 1) - math.lgamma(44 - n)
            return round(lc / math.log(2) + n * math.log2(10) + (43 - n) * math.log2(54), 2)
        if method == "passphrase": return round(4 * math.log2(8), 2)
        if method == "dictionary_based": return round(math.log2(8) + math.log2(len(SYM)), 2)
        if method == "mnemonic": return 30.0
        if method == "from_date": return 40.0
        if method == "from_initials": return 35.0
        if method == "leet_speak": return 45.0
        if method == "hash_based": return min(256.0, len(pwd) * math.log2(16))
        cs = 0
        if re.search(r'[a-z]', pwd): cs += 26
        if re.search(r'[A-Z]', pwd): cs += 26
        if re.search(r'\d', pwd): cs += 10
        if re.search(r'[^\w\s]', pwd): cs += 32
        return round(len(pwd) * math.log2(cs), 2) if cs else 0
    def strength(self, p):
        s = sum([len(p) >= 8, len(p) >= 12, len(p) >= 16,
                 bool(re.search(r'[a-z]', p)), bool(re.search(r'[A-Z]', p)),
                 bool(re.search(r'\d', p)), bool(re.search(r'[^\w\s]', p))])
        levels = ["Очень слабый", "Слабый", "Слабый", "Средний", "Средний", "Хороший", "Сильный", "Очень сильный"]
        return s, levels[min(s, 7)]

def generate_for_web(method, length, force_digits):
    g = Gen()
    try:
        pwd = getattr(g, method)(length, 8, force_digits)
        bits = g.entropy_bits(pwd, method)
        score, lvl = g.strength(pwd)
        return {"password": pwd, "entropy": bits, "strength": lvl, "score": score}
    except Exception as e:
        return {"error": str(e)}
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        for item in out: print(item["password"])
    return 0


def run_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog

    class App:
        # Дизайн
        BG = "#0a0a0a"
        BG_PANEL = "#141414"
        BG_ENTRY = "#1e1e1e"
        FG = "#d0d0d0"
        FG_DIM = "#777777"
        ACC = "#00ff9d"
        ACC_BLUE = "#00bfff"
        ACC_ORANGE = "#ffaa00"
        ACC_RED = "#ff5555"

        FONT_MAIN = ("Consolas", 11)
        FONT_BOLD = ("Consolas", 11, "bold")
        FONT_TITLE = ("Consolas", 18, "bold")
        FONT_PWD = ("Consolas", 15, "bold")

        def __init__(self, root):
            self.root = root
            self.g = Gen()
            self.history = []

            root.title("🔐 Password Generator — 2^256")
            root.configure(bg=self.BG)
            root.geometry("960x850")  # Чуть выше, чтобы поместилась подпись
            root.minsize(720, 700)

            # Стили для Combobox и Scale
            style = ttk.Style()