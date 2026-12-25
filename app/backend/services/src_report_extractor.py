"""Extract plain text from SRC report files (docx/doc/html/md).

Also usable as CLI:
    python3 src_report_extractor.py <filepath> <type>
"""

import logging
import sys

logger = logging.getLogger(__name__)


def extract_text(file_bytes: bytes, file_type: str) -> str:
    """
    Extract plain text from report file.

    Args:
        file_bytes: Raw file content.
        file_type: 'docx', 'doc', 'html', or 'md'.

    Returns:
        Extracted plain text string.

    Raises:
        ValueError: Unsupported file type.
    """
    if file_type == "docx":
        return _extract_docx(file_bytes)
    elif file_type == "doc":
        return _extract_doc(file_bytes)
    elif file_type == "html":
        return _extract_html(file_bytes)
    elif file_type == "md":
        return _extract_md(file_bytes)
    else:
        raise ValueError(f"Unsupported file type: {file_type}")


def _extract_docx(file_bytes: bytes) -> str:
    """Extract text from a Word document using python-docx."""
    try:
        from docx import Document
        import io
        doc = Document(io.BytesIO(file_bytes))
        paragraphs = [p.text for p in doc.paragraphs if p.text.strip()]
        return "\n".join(paragraphs)
    except Exception as e:
        logger.error("Failed to extract text from docx: %s", e)
        # Fallback: try raw text extraction
        return _decode_fallback(file_bytes)


def _extract_doc(file_bytes: bytes) -> str:
    """Extract text from an old-format .doc file using antiword."""
    import subprocess
    import tempfile
    import os

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".doc")
        os.write(fd, file_bytes)
        os.close(fd)

        result = subprocess.run(
            ["antiword", tmp_path],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0:
            return result.stdout.strip()
        else:
            logger.error("antiword failed: %s", result.stderr[:200])
            return _decode_fallback(file_bytes)
    except FileNotFoundError:
        logger.error("antiword not installed")
        return _decode_fallback(file_bytes)
    except Exception as e:
        logger.error("Failed to extract text from .doc: %s", e)
        return _decode_fallback(file_bytes)
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _extract_html(file_bytes: bytes) -> str:
    """Extract text from an HTML document using BeautifulSoup."""
    content = _decode_fallback(file_bytes)
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(content, "html.parser")
        return soup.get_text(separator="\n", strip=True)
    except Exception as e:
        logger.error("Failed to parse HTML: %s", e)
        return content


def _extract_md(file_bytes: bytes) -> str:
    """Extract text from a Markdown file (direct decode)."""
    return _decode_fallback(file_bytes)


def _decode_fallback(file_bytes: bytes) -> str:
    """Try UTF-8 first, fall back to latin-1."""
    try:
        return file_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return file_bytes.decode("latin-1")
        except Exception as e:
            logger.error("Failed to decode file bytes: %s", e)
            return file_bytes.decode("utf-8", errors="replace")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python3 src_report_extractor.py <filepath> <type>", file=sys.stderr)
        print("  type: docx, doc, html, md", file=sys.stderr)
        sys.exit(1)
    filepath = sys.argv[1]
    file_type = sys.argv[2]
    with open(filepath, "rb") as f:
        file_bytes = f.read()
    text = extract_text(file_bytes, file_type)
    if text:
        print(text[:50000])
    else:
        print("", file=sys.stderr)
        sys.exit(1)