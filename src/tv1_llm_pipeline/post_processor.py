import ast
import re


def extract_python_code(raw_text: str) -> str:
    """Tách khối code Python từ phản hồi LLM."""
    if not raw_text:
        return ""

    text = raw_text.strip()
    fenced = re.findall(r"```(?:python|py)?\s*\n(.*?)```", text, flags=re.DOTALL | re.IGNORECASE)
    if fenced:
        return max(fenced, key=len).strip() + "\n"

    return text + "\n"


def check_syntax(code: str) -> tuple[bool, str | None]:
    """Kiểm tra cú pháp Python bằng AST (không thực thi code)."""
    try:
        ast.parse(code)
        return True, None
    except SyntaxError as exc:
        return False, f"Line {exc.lineno}: {exc.msg}"