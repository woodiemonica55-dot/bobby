import secrets, string
import db

ALPHABET = string.ascii_uppercase + string.digits

def _block() -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(5))

def generate(credits: int, created_by: int, config: str | None = None) -> str:
    if credits not in (500, 750, 1000):
        raise ValueError("unsupported package")
    for _ in range(64):
        tok = f"TOK-{_block()}-{credits}"
        with db.connect() as c:
            exists = c.execute("SELECT 1 FROM tokens WHERE token=?", (tok,)).fetchone()
            if exists:
                continue
            c.execute(
                "INSERT INTO tokens(token,credits,status,created_by,config,created_at)"
                " VALUES(?,?,'AVAILABLE',?,?,?)",
                (tok, credits, created_by, config, db.now()))
        return tok
    raise RuntimeError("token space exhausted")