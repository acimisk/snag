import os
import subprocess
import sys
from pathlib import Path
from google import genai
from google.genai import types

MODEL_NAME = "gemini-3.5-flash-lite"


def get_git_root() -> Path:
    """Git reposunun ana (root) klasör yolunu bulur."""
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if result.returncode != 0:
        print("Hata: Bu klasör bir Git reposu değil.")
        sys.exit(1)
    return Path(result.stdout.strip())


def get_git_diff() -> tuple[str, list[str]]:
    """Değişiklikleri (diff) ve değişen dosya listesini döndürür."""
    try:
        # Önce unstaged değişikliklere bak (lock dosyalarını yoksay)
        result = subprocess.run(
            ["git", "diff", "--", ".", ":!package-lock.json", ":!*.lock"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        diff_output = result.stdout.strip()
        cmd_files = ["git", "diff", "--name-only", "--", ".", ":!package-lock.json", ":!*.lock"]

        # Unstaged boşsa staged (git add yapılmış) değişikliklere bak
        if not diff_output:
            result = subprocess.run(
                ["git", "diff", "--cached", "--", ".", ":!package-lock.json", ":!*.lock"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            )
            diff_output = result.stdout.strip()
            cmd_files = ["git", "diff", "--cached", "--name-only", "--", ".", ":!package-lock.json", ":!*.lock"]

        files_result = subprocess.run(cmd_files, capture_output=True, text=True, encoding="utf-8")
        changed_files = [f.strip() for f in files_result.stdout.splitlines() if f.strip()]

        return diff_output, changed_files
    except FileNotFoundError:
        print("Hata: Sistemde 'git' bulunamadı.")
        sys.exit(1)


def strip_code_fences(text: str) -> str:
    """Model cevabı ```jsx ... ``` içine sardıysa o satırları temizler."""
    lines = text.strip().splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines) + "\n"


def review_diff(client: genai.Client, diff_text: str) -> str:
    """Ajan 1: Kodu inceler ve hataları raporlar."""
    system_prompt = (
        "Sen kıdemli bir uygulama güvenliği (AppSec) ve yazılım mühendisisin. "
        "Sana verilen 'git diff' çıktısını incele.\n"
        "Sadece şunlara odaklan:\n"
        "1. Güvenlik açıkları (SQLi, XSS, hardcoded secret, hatalı auth vb.)\n"
        "2. Kritik bug'lar, unutulmuş test metinleri ve mantık hataları\n"
        "3. Çökme riski olan yerler\n\n"
        "Gereksiz övgü yapma. Sorun yoksa SADECE 'SORUN_YOK' yaz. "
        "Sorun varsa dosya adı, sorun ve çözüm önerisini maddeler halinde Türkçe yanıtla."
    )

    print(f"🔍 [Ajan 1 - Reviewer] Kodu inceliyor... ({len(diff_text)} karakter)\n")

    response = client.models.generate_content(
        model=MODEL_NAME,
        contents=f"Aşağıdaki git diff çıktısını incele:\n\n```diff\n{diff_text}\n```",
        config=types.GenerateContentConfig(
            system_instruction=system_prompt,
            temperature=0.2,
        ),
    )
    return response.text.strip()


def fix_file(client: genai.Client, file_path: Path, review_report: str) -> None:
    """Ajan 2: İnceleme raporuna göre dosyayı okur, düzeltir ve kaydeder."""
    original_code = file_path.read_text(encoding="utf-8")

    system_prompt = (
        "Sen bir otomatik kod düzeltme ajanısın (Fixer). "
        "Sana bir dosyanın tam içeriği ve Reviewer ajanının tespit ettiği hata raporu verilecek.\n"
        "KURALLAR:\n"
        "1. Sadece raporda belirtilen hataları düzelt, geri kalan koda ve formata dokunma.\n"
        "2. Çıktı olarak SADECE dosyanın düzeltilmiş tam kodunu ver.\n"
        "3. Açıklama, yorum, özür veya markdown kod bloğu (```) EKLEME."
    )

    print(f"🛠️  [Ajan 2 - Fixer] {file_path.name} düzeltiliyor...")

    response = client.models.generate_content(
        model=MODEL_NAME,
        contents=(
            f"### HATA RAPORU:\n{review_report}\n\n"
            f"### DOSYA ADI: {file_path.name}\n"
            f"### MEVCUT KOD:\n{original_code}"
        ),
        config=types.GenerateContentConfig(
            system_instruction=system_prompt,
            temperature=0.1,
        ),
    )

    fixed_code = strip_code_fences(response.text)

    if fixed_code.strip() == original_code.strip():
        print(f"ℹ️  {file_path.name} dosyasında değişiklik yapılmadı.")
        return

    file_path.write_text(fixed_code, encoding="utf-8")
    print(f"✅ {file_path.name} güncellendi ve kaydedildi!")


if __name__ == "__main__":
    if not os.getenv("GEMINI_API_KEY"):
        print("Hata: GEMINI_API_KEY ortam değişkeni tanımlı değil!")
        sys.exit(1)

    git_root = get_git_root()
    diff, changed_files = get_git_diff()

    if not diff:
        print("İncelenecek bir değişiklik (git diff) bulunamadı.")
        sys.exit(0)

    client = genai.Client()

    # 1. Aşamayı çalıştır (Reviewer)
    report = review_diff(client, diff)

    if "SORUN_YOK" in report:
        print("✅ Kod temiz. Kritik bir sorun tespit edilmedi.")
        sys.exit(0)

    print(report)
    print("\n" + "-" * 50)

    # 2. Aşama için kullanıcıdan onay al (Fixer)
    answer = input("\nBu sorunlar dosyalarda otomatik düzeltilsin mi? (e/h): ").strip().lower()
    if answer != "e":
        print("Düzeltme iptal edildi.")
        sys.exit(0)

    for rel_path in changed_files:
        full_path = git_root / rel_path
        if full_path.exists():
            fix_file(client, full_path, report)

    print("\n🎉 İşlem tamam! Ne değiştiğini görmek için 'git diff' yazabilirsin.")
