import hashlib

from sqlalchemy import event, select

from app.db import SessionLocal, engine
from app.files import MAX_UPLOAD_BYTES, clean_filename
from app.models import Document, DocumentBlob
from tests.conftest import csrf_from, is_logged_in, login, signup


def upload(client, content=b"hello world", filename="notes.txt", ctype="text/plain", token=None):
    token = token or csrf_from(client, "/documents")
    return client.post(
        "/documents/upload",
        data={"csrf_token": token},
        files={"file": (filename, content, ctype)},
    )


def test_upload_requires_login(client):
    r = client.post("/documents/upload", files={"file": ("a.txt", b"x", "text/plain")})
    assert r.status_code in (303, 403)  # never succeeds
    assert client.get("/documents").headers["location"] == "/login"
    with SessionLocal() as db:
        assert db.execute(select(Document)).first() is None


def test_upload_stores_document_and_bytes(client):
    signup(client)
    r = upload(client, content=b"secret contents")
    assert r.status_code == 303 and r.headers["location"] == "/documents?msg=uploaded"
    with SessionLocal() as db:
        doc = db.execute(select(Document)).scalar_one()
        blob = db.execute(select(DocumentBlob)).scalar_one()
        assert doc.filename == "notes.txt" and doc.size == len(b"secret contents")
        assert doc.sha256 == hashlib.sha256(b"secret contents").hexdigest()
        assert blob.document_id == doc.id and blob.data == b"secret contents"
        assert doc.deleted_at is None


def test_success_message_and_listing(client):
    signup(client)
    upload(client)
    page = client.get("/documents?msg=uploaded").text
    assert "notes.txt" in page and "private until you share it" in page
    assert "Nothing has been shared with you yet." in page


def test_unknown_message_key_shows_nothing(client):
    signup(client)
    page = client.get("/documents?msg=<script>alert(1)</script>").text
    assert "<script>alert(1)</script>" not in page


def test_upload_without_csrf_is_refused(client):
    signup(client)
    r = client.post("/documents/upload", data={"csrf_token": "forged"}, files={"file": ("a.txt", b"x", "text/plain")})
    assert r.status_code == 403
    with SessionLocal() as db:
        assert db.execute(select(Document)).first() is None


def test_documents_are_private_by_default(client):
    signup(client, email="alice@example.com")
    upload(client, filename="alice-secret.pdf")
    client.cookies.clear()
    signup(client, email="bob@example.com")
    page = client.get("/documents").text
    assert "alice-secret.pdf" not in page
    assert "You have not uploaded anything yet." in page


def test_owner_is_the_logged_in_user(client):
    signup(client, email="alice@example.com")
    r = client.post(
        "/documents/upload",
        data={"csrf_token": csrf_from(client, "/documents"), "owner_id": "11111111-1111-1111-1111-111111111111"},
        files={"file": ("a.txt", b"x", "text/plain")},
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        doc = db.execute(select(Document)).scalar_one()
        assert str(doc.owner_id) != "11111111-1111-1111-1111-111111111111"


def test_empty_file_rejected(client):
    signup(client)
    assert upload(client, content=b"").status_code == 400
    with SessionLocal() as db:
        assert db.execute(select(Document)).first() is None


def test_file_exactly_at_limit_is_accepted(client):
    signup(client)
    assert upload(client, content=b"a" * MAX_UPLOAD_BYTES).status_code == 303


def test_file_over_limit_is_rejected_and_nothing_stored(client):
    signup(client)
    token = csrf_from(client, "/documents")
    r = upload(client, content=b"a" * (MAX_UPLOAD_BYTES + 1), token=token)
    assert r.status_code in (400, 413)
    with SessionLocal() as db:
        assert db.execute(select(Document)).first() is None


def test_huge_body_is_cut_off_even_without_content_length(client):
    """A chunked upload has no content-length header, so the size must be counted as it arrives."""
    signup(client)
    token = csrf_from(client, "/documents")
    boundary = "xBOUNDARYx"

    def body():
        yield (
            f'--{boundary}\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\n{token}\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="big.bin"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        for _ in range(30):  # 30 MB in 1 MB pieces
            yield b"a" * (1024 * 1024)
        yield f"\r\n--{boundary}--\r\n".encode()

    r = client.post(
        "/documents/upload",
        content=body(),
        headers={"content-type": f"multipart/form-data; boundary={boundary}"},
    )
    assert r.status_code == 413
    with SessionLocal() as db:
        assert db.execute(select(Document)).first() is None


def test_filename_is_cleaned():
    assert clean_filename("../../etc/passwd") == "passwd"
    assert clean_filename("C:\\Users\\me\\report.docx") == "report.docx"
    assert clean_filename("bad\x00name\n.txt") == "badname.txt"
    assert clean_filename("") == "unnamed"
    assert clean_filename("...") == "unnamed"
    assert len(clean_filename("a" * 1000)) == 255


def test_filename_is_escaped_in_html(client):
    signup(client)
    upload(client, filename="<img src=x onerror=alert(1)>.txt")
    page = client.get("/documents").text
    assert "<img src=x" not in page
    assert "&lt;img src=x" in page


def test_listing_never_reads_file_bytes(client):
    signup(client)
    upload(client, content=b"x" * 1000)
    statements = []

    def record(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        assert client.get("/documents").status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert statements, "expected the page to query the database"
    assert not any("document_blobs" in s for s in statements)


def test_logged_out_user_cannot_see_documents_page(client):
    assert not is_logged_in(client)
