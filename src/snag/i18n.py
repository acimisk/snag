"""Internationalization (en/tr) message catalog and helpers."""

from snag.console import ANSI_BOLD, ANSI_GREEN, _colorize

DEFAULT_LANG = "en"

SUPPORTED_LANGUAGES = {
    "en": "English",
    "tr": "Türkçe",
}

MESSAGES = {
    "en": {
        "err_no_key": (
            "Error: GEMINI_API_KEY not found!\n"
            'Fix: Run `export GEMINI_API_KEY="..."` in your shell or add it to `.env`.'
        ),
        "err_not_git": "Error: Current directory is not a Git repository. (Tip: use `snag --path <file_or_dir>` to scan without Git.)",
        "err_path_not_found": "Error: Target path does not exist: {path}",
        "no_path_files": "✔ No scannable source files found under `{path}`.",
        "err_no_git": "Error: 'git' executable not found on PATH.",
        "err_analysis": "Error: Analysis failed -> {err}",
        "err_backup_read": "Error: Could not read backup file -> {err}",
        "err_invalid_lang": "Error: Unsupported language '{lang}'. Supported: {choices}",
        "no_diff": "No changes found in `git diff` to scan.",
        "scanning": "🔍 [snag] Running AppSec scan... ({scope}, {chars} chars)",
        "scanning_ollama": "🦙 [snag] Running offline AppSec scan via Ollama ({model} · {scope}, {chars} chars)...",
        "err_ollama_connect": "Could not connect to Ollama at {url}. Make sure `ollama serve` is running.",
        "err_ollama_model": "Model '{model}' not found in Ollama. Run: `ollama pull {model}`",
        "clean": "✔ Code is clean. No critical security vulnerabilities or bugs found.",
        "findings_header": "{count} FINDING(S) DETECTED",
        "lbl_location": "File",
        "lbl_issue": "Issue",
        "lbl_fix": "Fix",
        "lbl_preview": "Preview",
        "sarif_fix_prefix": "Fix: ",
        "warn_missing_patch_fields": "   ⚠ Missing file path or search block for patch.",
        "warn_file_missing": "   ⚠ File not found: {file}",
        "warn_no_match": "   ⚠ Matching code block not found ({file}); manual review needed.",
        "info_no_change": "   ℹ Patch produces no change ({file}).",
        "warn_skip_file": "⚠ File not found, skipping: {file}",
        "warn_skip_match": "⚠ Matching code block not found ({file}), manual review needed.",
        "patch_applied": "✔ Patch applied: {file}",
        "saved_json": "📄 JSON report saved: {path}",
        "saved_sarif": "📄 SARIF report saved: {path}",
        "saved_text": "📄 Report saved: {path}",
        "warn_fix_machine": (
            "Warning: Interactive --fix skipped in --format json/sarif stdout mode "
            "(pass --output to use both together)."
        ),
        "warn_no_applicable": "⚠ No matching patches could be applied automatically.",
        "confirm_apply": "Apply {count} patch(es) to files? (y/n): ",
        "applied_summary": (
            "\n✔ Applied {applied}/{total} patch(es). "
            "Review: `git diff` | Rollback: `snag --undo`"
        ),
        "patch_cancelled": "Patch application cancelled.",
        "undo_empty": "ℹ No snag patch backup found to undo.",
        "undo_restored_file": "↩ Restored: {file}",
        "undo_done": "\n✔ Restored {count} file(s) to their pre-patch state.",
        "lang_list_header": "Available languages:",
        "lang_list_hint": "\nChange default language: snag --lang <code>",
        "lang_saved": "✔ Default language updated: {name} ({code})",
        "prompt_lang_output": "English",
        "updating_git": "🔄 [snag] Editable install detected. Pulling latest changes via git ({path})...",
        "updating_pip": "🔄 [snag] Updating snag from GitHub ({url})...",
        "update_success": "✔ snag has been updated successfully.",
        "update_windows_detached": "⏳ Handing off update to pip in the background so Windows can release snag.exe (takes a few seconds)...",
        "update_failed": "❌ Update failed: {error}",
        "update_manual_hint": "   Manual fallback: python -m pip install --upgrade git+{url}",
        "update_timeout": "❌ Update timed out. Check your internet connection and try again.",
        "update_missing_tool": "❌ Required command not found: {cmd}",
        "update_up_to_date": "✔ snag is already up to date ({version}).",
        "set_key_prompt": "Enter your Gemini API key (input hidden): ",
        "set_key_saved": "✔ Gemini API key saved to {path}",
        "set_key_empty": "❌ API key cannot be empty.",
    },
    "tr": {
        "err_no_key": (
            "Hata: GEMINI_API_KEY bulunamadı!\n"
            'Çözüm: Terminalde `export GEMINI_API_KEY="..."` yapın veya `.env` dosyasına ekleyin.'
        ),
        "err_not_git": "Hata: Bu klasör bir Git reposu değil.",
        "err_no_git": "Hata: Sistemde 'git' bulunamadı.",
        "err_analysis": "Hata: Analiz sırasında sorun oluştu -> {err}",
        "err_backup_read": "Hata: Yedek dosyası okunamadı -> {err}",
        "err_invalid_lang": "Hata: Desteklenmeyen dil '{lang}'. Desteklenenler: {choices}",
        "no_diff": "İncelenecek bir değişiklik (git diff) bulunamadı.",
        "scanning": "🔍 [snag] AppSec taraması yapılıyor... ({scope}, {chars} karakter)",
        "scanning_ollama": "🦙 [snag] Ollama ile çevrimdışı AppSec taraması yapılıyor ({model} · {scope}, {chars} karakter)...",
        "err_ollama_connect": "Ollama sunucusuna bağlanılamadı ({url}). `ollama serve` çalışıyor mu?",
        "err_ollama_model": "Ollama içinde '{model}' modeli bulunamadı. Önce şunu çalıştırın: `ollama pull {model}`",
        "clean": "✔ Kod temiz. Kritik bir güvenlik açığı veya bug tespit edilmedi.",
        "findings_header": "{count} BULGU TESPİT EDİLDİ",
        "lbl_location": "Konum",
        "lbl_issue": "Sorun",
        "lbl_fix": "Çözüm",
        "lbl_preview": "Önizleme",
        "sarif_fix_prefix": "Öneri: ",
        "warn_missing_patch_fields": "   ⚠ Patch için geçerli dosya veya search bloğu eksik.",
        "warn_file_missing": "   ⚠ Dosya bulunamadı: {file}",
        "warn_no_match": "   ⚠ Eşleşen kod bloğu bulunamadı ({file}), manuel kontrol gerekli.",
        "info_no_change": "   ℹ Değişiklik oluşturmuyor ({file}).",
        "warn_skip_file": "⚠ Dosya bulunamadı, atlanıyor: {file}",
        "warn_skip_match": "⚠ Eşleşen kod bloğu bulunamadı ({file}), manuel kontrol gerekli.",
        "patch_applied": "✔ Patch uygulandı: {file}",
        "saved_json": "📄 JSON raporu kaydedildi: {path}",
        "saved_sarif": "📄 SARIF raporu kaydedildi: {path}",
        "saved_text": "📄 Rapor kaydedildi: {path}",
        "warn_fix_machine": (
            "Uyarı: --format json/sarif stdout modundayken etkileşimli --fix atlandı "
            "(--output ile dosya belirterek birlikte kullanabilirsiniz)."
        ),
        "warn_no_applicable": "⚠ Otomatik uygulanabilecek eşleşen patch bulunamadı.",
        "confirm_apply": "Bu {count} patch dosyalara uygulansın mı? (e/h): ",
        "applied_summary": (
            "\n✔ {applied}/{total} patch uygulandı. "
            "Kontrol için: `git diff` | Geri almak için: `snag --undo`"
        ),
        "patch_cancelled": "Patch uygulaması iptal edildi.",
        "undo_empty": "ℹ Geri alınacak bir snag patch yedeği bulunamadı.",
        "undo_restored_file": "↩ Geri alındı: {file}",
        "undo_done": "\n✔ {count} dosya patch öncesi haline döndürüldü.",
        "lang_list_header": "Mevcut diller:",
        "lang_list_hint": "\nVarsayılan dili değiştirmek için: snag --lang <kod>",
        "lang_saved": "✔ Varsayılan dil güncellendi: {name} ({code})",
        "prompt_lang_output": "Turkish",
        "updating_git": "🔄 [snag] Geliştirici (editable) kurulum algılandı. Git ile güncelleniyor ({path})...",
        "updating_pip": "🔄 [snag] snag GitHub üzerinden güncelleniyor ({url})...",
        "update_success": "✔ snag başarıyla güncellendi.",
        "update_windows_detached": "⏳ Windows snag.exe kilidini bıraksın diye güncelleme pip'e devredildi (birkaç saniye içinde tamamlanır)...",
        "update_failed": "❌ Güncelleme başarısız: {error}",
        "update_manual_hint": "   Manuel güncelleme: python -m pip install --upgrade git+{url}",
        "update_timeout": "❌ Güncelleme zaman aşımına uğradı. İnternet bağlantınızı kontrol edip tekrar deneyin.",
        "update_missing_tool": "❌ Gerekli komut bulunamadı: {cmd}",
        "update_up_to_date": "✔ snag zaten güncel ({version}).",
        "set_key_prompt": "Gemini API anahtarınızı girin (gizli yazılır): ",
        "set_key_saved": "✔ Gemini API anahtarı kaydedildi: {path}",
        "set_key_empty": "❌ API anahtarı boş olamaz.",
    },
}

def msg(key: str, lang: str = DEFAULT_LANG, **kwargs) -> str:
    """Seçili dile göre mesaj döndürür."""
    table = MESSAGES.get(lang, MESSAGES[DEFAULT_LANG])
    template = table.get(key, MESSAGES[DEFAULT_LANG][key])
    return template.format(**kwargs) if kwargs else template

def print_languages(active_lang: str, use_color: bool = True) -> None:
    """Mevcut dilleri ve aktif varsayılan dili listeler."""
    print(msg("lang_list_header", active_lang))
    for code, name in SUPPORTED_LANGUAGES.items():
        marker = _colorize("*", ANSI_GREEN, use_color) if code == active_lang else " "
        code_styled = (
            _colorize(code, ANSI_BOLD, use_color) if code == active_lang else code
        )
        print(f"  {marker} {code_styled:<4} {name}")
    print(msg("lang_list_hint", active_lang))

