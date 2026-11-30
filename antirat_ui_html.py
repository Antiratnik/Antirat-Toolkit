def build_html_ui(logo_uri: str = "") -> str:
    logo_img_tag = f'<img src="{logo_uri}" alt="AntiRAT" class="brand-logo">' if logo_uri else ""

    return r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AntiRAT v1.2</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #181a1f;
    --surface: #21242b;
    --surface-hover: #282c35;
    --border: #2e323d;
    --scroll-thumb: #393f4d;
    --scroll-thumb-hover: #4b5365;
    --text: #e6e8ec;
    --muted: #9aa0ac;
    --accent: #4c7ef3;
    --accent-hover: #3b6ce0;
    --rat-red: #da4848;
    --safe: #3ba55d;
    --safe-bg: rgba(59, 165, 93, 0.11);
    --safe-border: rgba(59, 165, 93, 0.28);
    --danger: #d95858;
    --danger-bg: rgba(217, 88, 88, 0.11);
    --danger-border: rgba(217, 88, 88, 0.30);
  }

  body.light-theme {
    color-scheme: light;
    --bg: #f3f5f8;
    --surface: #ffffff;
    --surface-hover: #eef1f6;
    --border: #dfe3eb;
    --scroll-thumb: #c5ccd8;
    --scroll-thumb-hover: #aab3c2;
    --text: #1c2026;
    --muted: #646c7a;
    --accent: #3568e4;
    --accent-hover: #2856c8;
    --rat-red: #d13838;
    --safe: #2b8a48;
    --safe-bg: rgba(43, 138, 72, 0.10);
    --safe-border: rgba(43, 138, 72, 0.28);
    --danger: #cc3b3b;
    --danger-bg: rgba(204, 59, 59, 0.08);
    --danger-border: rgba(204, 59, 59, 0.26);
  }

  * {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
    user-select: none;
  }

  ::-webkit-scrollbar {
    width: 10px;
    height: 10px;
  }

  ::-webkit-scrollbar-track {
    background: transparent;
  }

  ::-webkit-scrollbar-thumb {
    background-color: var(--scroll-thumb);
    border-radius: 99px;
    border: 2px solid var(--bg);
  }

  ::-webkit-scrollbar-thumb:hover {
    background-color: var(--scroll-thumb-hover);
  }

  ::-webkit-scrollbar-corner {
    background: transparent;
  }

  body {
    background-color: var(--bg);
    color: var(--text);
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
    font-size: 14px;
    line-height: 1.5;
    height: 100vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    transition: background-color 0.15s, color 0.15s;
  }

  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding: 12px 22px;
    border-bottom: 1px solid var(--border);
    background-color: var(--surface);
    flex-shrink: 0;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-shrink: 0;
  }

  .brand-logo {
    width: 28px;
    height: 28px;
    border-radius: 7px;
  }

  .brand-wordmark {
    font-size: 16.5px;
    font-weight: 800;
    letter-spacing: 0.7px;
    display: flex;
    align-items: center;
    gap: 2px;
  }

  .brand-anti { color: var(--text); }
  .brand-rat { color: var(--rat-red); }

  .brand-ver {
    font-size: 11px;
    font-weight: 600;
    color: var(--muted);
    background-color: var(--bg);
    border: 1px solid var(--border);
    padding: 1.5px 6px;
    border-radius: 5px;
    margin-left: 5px;
    letter-spacing: 0.2px;
  }

  .nav-tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    background-color: var(--bg);
    padding: 4px;
    border-radius: 10px;
    border: 1px solid var(--border);
  }

  .tab-btn {
    background: transparent;
    color: var(--muted);
    border: none;
    padding: 6px 14px;
    border-radius: 7px;
    font-size: 13.5px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background 0.15s, color 0.15s;
  }

  .tab-btn:hover {
    color: var(--text);
  }

  .tab-btn.active {
    background-color: var(--surface);
    color: var(--text);
    box-shadow: 0 1px 3px rgba(0,0,0,0.14);
  }

  .admin-pill {
    font-size: 12px;
    color: var(--muted);
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 6px 12px;
    border-radius: 8px;
    cursor: pointer;
    white-space: nowrap;
    transition: border-color 0.15s, color 0.15s;
  }

  .admin-pill:hover {
    color: var(--text);
    border-color: var(--muted);
  }

  .admin-pill.is-admin {
    color: var(--safe);
    border-color: var(--safe-border);
    cursor: default;
  }

  .scroll-area {
    flex: 1;
    width: 100%;
    overflow-y: auto;
    overflow-x: hidden;
  }

  .content-inner {
    max-width: 820px;
    width: 100%;
    margin: 0 auto;
    padding: 24px 22px 28px;
  }

  .view {
    display: none;
  }
  .view.active {
    display: block;
  }

  .card {
    background-color: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 22px;
    margin-bottom: 16px;
    min-width: 0;
    overflow: hidden;
  }

  .hero-card {
    text-align: center;
    padding: 32px 24px;
    transition: border-color 0.15s, background-color 0.15s;
  }

  .hero-card.drop-active {
    border-color: var(--accent);
    background-color: var(--surface-hover);
  }

  .status-circle {
    width: 54px;
    height: 54px;
    border-radius: 50%;
    margin: 0 auto 15px;
    display: flex;
    align-items: center;
    justify-content: center;
    background-color: rgba(76, 126, 243, 0.12);
    color: var(--accent);
    font-size: 21px;
    font-weight: 600;
  }

  .status-circle.safe {
    background-color: var(--safe-bg);
    color: var(--safe);
  }

  .status-circle.danger {
    background-color: var(--danger-bg);
    color: var(--danger);
  }

  .hero-title {
    font-size: 18.5px;
    font-weight: 600;
    margin-bottom: 8px;
    overflow-wrap: anywhere;
  }

  .hero-sub {
    color: var(--muted);
    max-width: 520px;
    margin: 0 auto 22px;
    font-size: 14px;
    overflow-wrap: anywhere;
  }

  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    border: 1px solid var(--border);
    background-color: var(--surface-hover);
    color: var(--text);
    padding: 9px 20px;
    border-radius: 9px;
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background 0.15s, opacity 0.15s, border-color 0.15s;
  }

  .btn:hover:not(:disabled) {
    border-color: var(--muted);
  }

  .btn:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .btn-primary {
    background-color: var(--accent);
    border-color: var(--accent);
    color: #ffffff;
  }

  .btn-primary:hover:not(:disabled) {
    background-color: var(--accent-hover);
    border-color: var(--accent-hover);
  }

  .btn-danger {
    background-color: var(--danger);
    border-color: var(--danger);
    color: #ffffff;
  }

  .btn-sm {
    padding: 6px 13px;
    font-size: 13px;
    border-radius: 7px;
  }

  .progress-wrap {
    display: none;
    max-width: 320px;
    margin: 18px auto 0;
  }

  .progress-wrap.visible {
    display: block;
  }

  .progress-bar {
    height: 5px;
    background-color: var(--bg);
    border-radius: 99px;
    overflow: hidden;
  }

  .progress-bar-fill {
    width: 38%;
    height: 100%;
    background-color: var(--accent);
    border-radius: 99px;
    animation: slide 1.25s infinite ease-in-out;
  }

  @keyframes slide {
    0% { transform: translateX(-100%); }
    100% { transform: translateX(300%); }
  }

  .list-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 14px;
  }

  .list-title {
    font-size: 15px;
    font-weight: 600;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .threat-item {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    padding: 13px 15px;
    background-color: var(--surface);
    border: 1px solid var(--border);
    border-left: 3px solid var(--high-border, rgba(245, 158, 11, 0.55));
    border-radius: 10px;
    margin-bottom: 10px;
    min-width: 0;
  }

  .threat-item.sev-critical {
    border-left-color: rgba(218, 72, 72, 0.72);
  }

  .threat-item.sev-medium {
    border-left-color: rgba(148, 163, 184, 0.5);
  }

  .threat-item input[type="checkbox"] {
    width: 16px;
    height: 16px;
    margin-top: 3px;
    flex-shrink: 0;
    accent-color: var(--accent);
    cursor: pointer;
  }

  .threat-body {
    flex: 1;
    min-width: 0;
  }

  .threat-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 4px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .threat-title {
    font-weight: 600;
    font-size: 14px;
    overflow-wrap: anywhere;
  }

  .threat-meta-pill {
    display: inline-flex;
    align-items: center;
    font-size: 11.5px;
    padding: 2px 8px;
    border-radius: 999px;
    font-weight: 500;
    background-color: rgba(148, 163, 184, 0.12);
    color: var(--muted);
    white-space: nowrap;
  }

  .threat-meta-pill.sev-critical {
    background-color: rgba(218, 72, 72, 0.12);
    color: #ef8a8a;
  }

  .threat-meta-pill.sev-high {
    background-color: rgba(217, 145, 45, 0.12);
    color: #e6b469;
  }

  .threat-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 8px;
    padding-top: 7px;
    border-top: 1px solid rgba(148, 163, 184, 0.1);
  }

  .threat-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .btn-ghost {
    background: transparent;
    border: 1px solid transparent;
    color: var(--muted);
    font-size: 12px;
    padding: 3px 8px;
    border-radius: 6px;
    cursor: pointer;
    font-family: inherit;
  }

  .btn-ghost:hover:not(:disabled) {
    color: var(--text);
    background-color: rgba(148, 163, 184, 0.1);
    border-color: var(--border);
  }

  .btn-ghost:disabled {
    opacity: 0.55;
    cursor: default;
  }

  .threat-details-box {
    display: none;
    margin-top: 8px;
    padding: 8px 10px;
    border-radius: 7px;
    background-color: rgba(148, 163, 184, 0.06);
    font-size: 12.5px;
    color: var(--muted);
    line-height: 1.45;
  }

  .threat-details-box.open {
    display: block;
  }

  .badge {
    display: inline-block;
    font-size: 12px;
    padding: 2.5px 9px;
    border-radius: 6px;
    font-weight: 500;
    max-width: 100%;
    overflow-wrap: anywhere;
  }

  .badge-danger {
    background-color: var(--danger-bg);
    color: var(--danger);
    border: 1px solid var(--danger-border);
  }

  .badge-safe {
    background-color: var(--safe-bg);
    color: var(--safe);
    border: 1px solid var(--safe-border);
  }

  .badge-critical {
    background-color: rgba(218, 72, 72, 0.22);
    color: #ff7b7b;
    border: 1px solid rgba(218, 72, 72, 0.45);
    font-weight: 600;
    letter-spacing: 0.3px;
  }

  .badge-high {
    background-color: rgba(232, 146, 56, 0.16);
    color: #f0a854;
    border: 1px solid rgba(232, 146, 56, 0.38);
    font-weight: 600;
  }

  .badge-medium {
    background-color: rgba(154, 160, 172, 0.14);
    color: var(--muted);
    border: 1px solid var(--border);
  }

  body.light-theme .badge-critical {
    color: #b82222;
  }

  body.light-theme .badge-high {
    color: #b35c00;
  }

  .filter-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 12px;
  }

  .filter-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .filter-pill {
    background-color: var(--surface);
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 99px;
    padding: 5px 12px;
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
    transition: all 0.14s;
  }

  .filter-pill:hover {
    color: var(--text);
    background-color: var(--surface-hover);
  }

  .filter-pill.active {
    background-color: var(--accent);
    border-color: var(--accent);
    color: #ffffff;
  }

  .search-input {
    width: 100%;
    background-color: var(--surface);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 9px 13px;
    border-radius: 9px;
    font-size: 13.5px;
    outline: none;
    margin-bottom: 12px;
    user-select: text;
    transition: border-color 0.15s;
  }

  .search-input:focus {
    border-color: var(--accent);
  }

  .toast-stack {
    position: fixed;
    right: 18px;
    bottom: 18px;
    z-index: 9999;
    display: flex;
    flex-direction: column;
    gap: 8px;
    max-width: min(400px, calc(100vw - 36px));
    pointer-events: none;
  }

  .toast {
    background-color: var(--surface);
    border: 1px solid var(--safe-border);
    color: var(--text);
    padding: 11px 15px;
    border-radius: 10px;
    font-size: 13.5px;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
    border-left: 4px solid var(--safe);
    pointer-events: auto;
    overflow-wrap: anywhere;
    animation: toastIn 0.18s ease-out;
  }

  .toast.toast-error {
    border-color: var(--danger-border);
    border-left-color: var(--danger);
  }

  @keyframes toastIn {
    from { opacity: 0; transform: translateY(8px); }
    to { opacity: 1; transform: translateY(0); }
  }

  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 10000;
    background: rgba(12, 14, 18, 0.72);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .modal-backdrop.visible {
    display: flex;
  }

  .modal-box {
    width: 100%;
    max-width: 430px;
    background-color: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px 22px;
    box-shadow: 0 14px 40px rgba(0, 0, 0, 0.45);
  }

  .modal-title {
    font-size: 16px;
    font-weight: 600;
    margin-bottom: 8px;
  }

  .modal-desc {
    font-size: 13.5px;
    color: var(--muted);
    line-height: 1.5;
    margin-bottom: 18px;
  }

  .modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }

  .verdict-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    padding: 12px 15px;
    border-radius: 9px;
    margin-bottom: 16px;
    font-weight: 600;
    font-size: 14px;
    overflow-wrap: anywhere;
  }

  .verdict-banner.safe {
    background-color: var(--safe-bg);
    border: 1px solid var(--safe-border);
    color: var(--safe);
  }

  .verdict-banner.danger {
    background-color: var(--danger-bg);
    border: 1px solid var(--danger-border);
    color: var(--danger);
  }

  .threat-path {
    font-family: 'Consolas', monospace;
    font-size: 12.5px;
    color: var(--text);
    overflow-wrap: anywhere;
    word-break: break-word;
    margin-bottom: 4px;
    user-select: text;
  }

  .threat-reason {
    font-size: 13px;
    color: var(--muted);
    overflow-wrap: anywhere;
    user-select: text;
  }

  .file-controls {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .pw-group {
    display: inline-flex;
    align-items: center;
    background-color: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0 11px;
    max-width: 100%;
    transition: border-color 0.15s;
  }

  .pw-group:focus-within {
    border-color: var(--accent);
  }

  .pw-prefix {
    font-size: 12.5px;
    color: var(--muted);
    margin-right: 7px;
    white-space: nowrap;
  }

  .pw-input {
    background: transparent;
    border: none;
    color: var(--text);
    padding: 8px 2px;
    font-size: 13.5px;
    font-family: 'Consolas', monospace;
    width: 120px;
    outline: none;
    user-select: text;
  }

  .select-input {
    background-color: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 8px 12px;
    border-radius: 8px;
    font-size: 13.5px;
    outline: none;
  }

  .select-input:focus {
    border-color: var(--accent);
  }

  .kv-row {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 16px;
    padding: 10px 0;
    border-bottom: 1px solid var(--border);
    font-size: 13.5px;
    min-width: 0;
  }

  .kv-row:last-of-type {
    border-bottom: none;
  }

  .kv-label {
    width: 190px;
    color: var(--muted);
    flex-shrink: 0;
  }

  .kv-val {
    flex: 1;
    min-width: 200px;
    overflow-wrap: anywhere;
    word-break: break-word;
    user-select: text;
  }

  details {
    margin-top: 14px;
    background-color: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 14px;
    min-width: 0;
  }

  summary {
    cursor: pointer;
    color: var(--muted);
    font-size: 13px;
    font-weight: 500;
  }

  pre {
    margin-top: 10px;
    font-family: 'Consolas', monospace;
    font-size: 12px;
    color: var(--muted);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
    user-select: text;
  }

  .q-item, .excl-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
    padding: 13px 16px;
    background-color: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 8px;
    min-width: 0;
  }

  .excl-item {
    background-color: var(--bg);
    padding: 10px 14px;
  }

  .q-actions {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }

  .empty-note {
    text-align: center;
    color: var(--muted);
    padding: 28px 20px;
  }

  .notice {
    padding: 12px 16px;
    border-radius: 9px;
    margin-bottom: 16px;
    font-size: 13.5px;
    background-color: var(--safe-bg);
    border: 1px solid var(--safe-border);
    color: var(--safe);
    display: none;
    overflow-wrap: anywhere;
  }
  .notice.error-notice {
    background-color: var(--danger-bg);
    border-color: var(--danger-border);
    color: var(--danger);
  }
  .notice.visible {
    display: block;
  }

  .setting-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 14px 0;
    border-bottom: 1px solid var(--border);
    min-width: 0;
  }

  .setting-row:last-child {
    border-bottom: none;
    padding-bottom: 0;
  }

  .setting-row:first-of-type {
    padding-top: 6px;
  }

  .setting-text {
    flex: 1;
    min-width: 0;
  }

  .setting-title {
    font-weight: 500;
    font-size: 14px;
    margin-bottom: 2px;
    overflow-wrap: anywhere;
  }

  .setting-desc {
    font-size: 12.5px;
    color: var(--muted);
    overflow-wrap: anywhere;
  }

  .switch {
    position: relative;
    display: inline-block;
    width: 42px;
    height: 24px;
    flex-shrink: 0;
  }

  .switch input {
    opacity: 0;
    width: 0;
    height: 0;
  }

  .slider {
    position: absolute;
    cursor: pointer;
    inset: 0;
    background-color: var(--border);
    border-radius: 24px;
    transition: 0.18s;
  }

  .slider:before {
    position: absolute;
    content: "";
    height: 18px;
    width: 18px;
    left: 3px;
    bottom: 3px;
    background-color: #ffffff;
    border-radius: 50%;
    transition: 0.18s;
  }

  .switch input:checked + .slider {
    background-color: var(--accent);
  }

  .switch input:checked + .slider:before {
    transform: translateX(18px);
  }

  .update-banner {
    display: none;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    background-color: var(--surface);
    border: 1px solid var(--accent);
    border-radius: 10px;
    padding: 11px 15px;
    margin-bottom: 16px;
    font-size: 13.5px;
  }

  .update-banner.visible {
    display: flex;
  }

  .update-banner-text {
    display: flex;
    align-items: center;
    gap: 9px;
    flex: 1;
    min-width: 220px;
    color: var(--text);
  }

  .update-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background-color: var(--accent);
    flex-shrink: 0;
  }

  .update-banner-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  @media (max-width: 680px) {
    header {
      justify-content: center;
      padding: 10px 14px;
    }
    .content-inner {
      padding: 16px 14px 24px;
    }
    .card {
      padding: 16px;
    }
    .kv-label {
      width: 100%;
    }
    .kv-val {
      min-width: 100%;
    }
    .setting-row {
      flex-wrap: wrap;
    }
  }
</style>
</head>
<body>

<header>
  <div class="brand">
    """ + logo_img_tag + r"""
    <div class="brand-wordmark">
      <span class="brand-anti">ANTI</span><span class="brand-rat">RAT</span><span class="brand-ver">v1.2</span>
    </div>
  </div>

  <nav class="nav-tabs">
    <button class="tab-btn active" data-tab="scan">Сканирование</button>
    <button class="tab-btn" data-tab="file">Анализ файла</button>
    <button class="tab-btn" data-tab="quarantine">Карантин</button>
    <button class="tab-btn" data-tab="settings">Настройки</button>
  </nav>

  <button id="adminBtn" class="admin-pill">Запустить от администратора</button>
</header>

<div class="scroll-area">
  <main class="content-inner">
    <div id="intelUpdateBanner" class="update-banner">
      <div class="update-banner-text">
        <span class="update-dot"></span>
        <span id="intelUpdateText">Доступно обновление кастомных правил и базы угроз.</span>
      </div>
      <div class="update-banner-actions">
        <button id="appUpdateBtn" class="btn btn-sm" style="display: none;">Скачать релиз</button>
        <button id="intelUpdateNowBtn" class="btn btn-primary btn-sm">Обновить сейчас</button>
        <button id="intelUpdateDismissBtn" class="btn btn-sm" title="Скрыть">Скрыть</button>
      </div>
    </div>

    <section id="view-scan" class="view active">
      <div id="cleanNotice" class="notice"></div>

      <div class="card hero-card">
        <div id="scanIcon" class="status-circle">&#10003;</div>
        <div id="scanTitle" class="hero-title">Проверка системы на RAT</div>
        <div id="scanSub" class="hero-sub">
          Проверяет ОЗУ процессов, скрытые рабочие столы HVNC, системные мьютексы, сетевые соединения и автозагрузку на наличие RAT.
        </div>

        <div style="display:flex; gap:10px; justify-content:center; flex-wrap:wrap;">
          <button id="startScanBtn" class="btn btn-primary">Начать проверку</button>
          <button id="scanFolderBtn" class="btn">Папка / Флешка</button>
          <button id="cancelScanBtn" class="btn btn-danger" style="display: none;">Отмена</button>
          <button id="exportReportBtn" class="btn" style="display: none;">Экспорт отчёта</button>
        </div>

        <div id="scanProgress" class="progress-wrap">
          <div class="progress-bar"><div class="progress-bar-fill"></div></div>
        </div>
      </div>

      <div id="findingsWrap" style="display: none;">
        <div class="list-header">
          <div id="findingsCountLabel" class="list-title">Обнаруженные угрозы</div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button id="toggleSelectAllBtn" class="btn btn-sm">Снять все</button>
            <button id="bootRemediateBtn" class="btn btn-danger btn-sm" style="display: none;">Лечить с перезагрузкой</button>
            <button id="remediateBtn" class="btn btn-danger btn-sm">Обезвредить выбранные</button>
          </div>
        </div>
        <div id="cleanProgress" class="progress-wrap" style="max-width: 100%; margin: 0 0 14px 0;">
          <div id="cleanProgressText" class="setting-desc" style="margin-bottom: 6px;">Подготовка обезвреживания угроз...</div>
          <div class="progress-bar"><div class="progress-bar-fill"></div></div>
        </div>
        <div id="findingsFilters" class="filter-bar">
          <div class="filter-pills">
            <button type="button" class="filter-pill active" data-filter="all">Все</button>
            <button type="button" class="filter-pill" data-filter="mem">Память / HVNC</button>
            <button type="button" class="filter-pill" data-filter="persist">Автозагрузка и файлы</button>
            <button type="button" class="filter-pill" data-filter="net">Сеть C2</button>
            <button type="button" class="filter-pill" data-filter="boot">Буткит / Ядро</button>
          </div>
        </div>
        <div id="findingsList"></div>
      </div>
    </section>

    <section id="view-file" class="view">
      <div id="fileSubmitNotice" class="notice"></div>

      <div id="fileDropCard" class="card hero-card">
        <div class="hero-title">Статический разбор файла или архива</div>
        <div class="hero-sub">
          Выберите файл или просто перетащите его в окно: анализ выполняется строго в памяти без запуска.
        </div>
        <div class="file-controls">
          <button id="pickFileBtn" class="btn btn-primary">Выбрать файл</button>
          <div class="pw-group">
            <span class="pw-prefix">Пароль архива:</span>
            <input id="zipPwInput" type="text" class="pw-input" value="infected" placeholder="infected" spellcheck="false">
          </div>
        </div>
        <div id="fileProgress" class="progress-wrap">
          <div class="progress-bar"><div class="progress-bar-fill"></div></div>
        </div>
      </div>

      <div id="fileResultCard" class="card" style="display: none;"></div>
    </section>

    <section id="view-quarantine" class="view">
      <div class="list-header">
        <div>
          <div class="list-title">Карантин</div>
          <div class="setting-desc">Изолированные файлы зашифрованы — их можно восстановить, удалить или отправить на анализ</div>
        </div>
        <div class="q-actions">
          <button id="clearQuarBtn" class="btn btn-sm" style="display: none;">Очистить всё</button>
          <button id="refreshQuarBtn" class="btn btn-sm">Обновить</button>
        </div>
      </div>
      <div id="quarantineNotice" class="notice"></div>
      <input id="quarantineSearchInput" type="text" class="search-input" placeholder="Поиск по пути, имени файла или семейству..." spellcheck="false" style="display: none;">
      <div id="quarantineList"></div>
    </section>

    <section id="view-settings" class="view">
      <div id="settingsNotice" class="notice"></div>

      <div class="card">
        <div class="list-title" style="margin-bottom: 10px;">Параметры сканирования</div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Сканировать память процессов (ОЗУ)</div>
            <div class="setting-desc">Ищет бесфайловые RAT, инжекты в чужие процессы и патчи AMSI/ETW</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optScanMem" checked>
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Проверять дроп-директории на диске</div>
            <div class="setting-desc">Дополнительно сканирует исполняемые файлы в AppData, Temp и Public</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optDeepScan" checked>
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Сохранять дампы памяти при срабатывании</div>
            <div class="setting-desc">Записывает найденные в ОЗУ модули RAT в папку dumps для ручного реверса</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optDumpMem">
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Тема интерфейса</div>
            <div class="setting-desc">Переключение между тёмным и светлым оформлением</div>
          </div>
          <select id="optTheme" class="select-input">
            <option value="dark">Тёмная</option>
            <option value="light">Светлая</option>
          </select>
        </div>
      </div>

      <div class="card">
        <div class="list-header" style="margin-bottom: 8px;">
          <div class="setting-text">
            <div class="list-title">Исключения</div>
            <div class="setting-desc">Файлы и папки из этого списка пропускаются при сканировании и очистке</div>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button id="addExclFolderBtn" class="btn btn-sm">Добавить папку</button>
            <button id="addExclFileBtn" class="btn btn-sm">Добавить файл</button>
          </div>
        </div>
        <div id="exclusionsList" style="margin-top: 12px;"></div>
      </div>

      <div class="card">
        <div class="list-title" style="margin-bottom: 10px;">Обновления и дополнительные модули</div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Базы сигнатур и C2</div>
            <div id="dbInfoText" class="setting-desc">Загрузка сведений...</div>
          </div>
          <div class="q-actions">
            <button id="checkUpdatesNowBtn" class="btn btn-sm">Проверить обновления</button>
            <button id="updateDbBtn" class="btn btn-sm">Обновить базы</button>
          </div>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Анализатор упаковщиков Detect It Easy</div>
            <div id="dieStatusText" class="setting-desc">Определение компилятора и протектора при разборе файлов</div>
          </div>
          <button id="installDieBtn" class="btn btn-sm">Скачать автоматически</button>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Декомпилятор .NET ILSpy CLI</div>
            <div id="ilspyStatusText" class="setting-desc">Глубокий разбор C# кода и поиск скрытых строк в .NET файлах</div>
          </div>
          <button id="installIlspyBtn" class="btn btn-sm">Скачать автоматически</button>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Использовать ilspycmd при разборе и скане .NET</div>
            <div class="setting-desc">Декомпилировать .NET-файлы во вкладке «Анализ файла» и при проверке папок/флешек (отключите для быстрого режима)</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optUseIlspy" checked>
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Восстановление политик Windows после RAT</div>
            <div class="setting-desc">Разблокировка TaskMgr, Regedit, CMD, UAC, Defender и ассоциаций .exe</div>
          </div>
          <button id="repairWindowsBtn" class="btn btn-sm">Восстановить систему</button>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Фоновый Watchdog в трее и анти-винлокер</div>
            <div class="setting-desc">Сворачивать в трей, ловить активные винлокеры в реальном времени (без нагрузки на ЦП) и делать тихий скан каждые 15 мин</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optWatchdog">
            <span class="slider"></span>
          </label>
        </div>

        <div class="setting-row">
          <div class="setting-text">
            <div class="setting-title">Анонимная статистика запусков</div>
            <div class="setting-desc">Разрешить учёт в общем количестве пользователей (никакие данные с компьютера не собираются)</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="optAnonTelemetry" checked>
            <span class="slider"></span>
          </label>
        </div>
      </div>
    </section>
  </main>
</div>

<div id="toastStack" class="toast-stack"></div>

<div id="confirmModal" class="modal-backdrop">
  <div class="modal-box">
    <div id="confirmModalTitle" class="modal-title">Подтверждение</div>
    <div id="confirmModalDesc" class="modal-desc"></div>
    <div class="modal-actions">
      <button id="confirmModalCancel" class="btn btn-sm">Отмена</button>
      <button id="confirmModalOk" class="btn btn-danger btn-sm">Подтвердить</button>
    </div>
  </div>
</div>

<script>
  let currentFindings = [];
  let activeFindingFilter = 'all';
  let allQuarantineItems = [];
  let pendingConfirmCb = null;
  let lastElapsedSec = 0;
  let lastScannedFolder = '';
  let pendingAppReleaseUrl = '';
  let pendingAppReleaseSha256 = '';
  let appIsAdmin = false;
  let currentSettings = {
    scan_memory: true,
    deep_scan: true,
    dump_memory: false,
    theme: 'dark',
    anon_telemetry: true,
    watchdog_enabled: false,
    exclusions: []
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(text, isErr = false) {
    const stack = document.getElementById('toastStack');
    if (!stack || !text) return;
    const t = document.createElement('div');
    t.className = 'toast' + (isErr ? ' toast-error' : '');
    t.textContent = text;
    stack.appendChild(t);
    setTimeout(() => {
      t.style.opacity = '0';
      t.style.transition = 'opacity 0.2s';
      setTimeout(() => t.remove(), 220);
    }, 3600);
  }

  function openConfirmModal(title, desc, okLabel, onOk) {
    const modal = document.getElementById('confirmModal');
    document.getElementById('confirmModalTitle').textContent = title || 'Подтверждение';
    document.getElementById('confirmModalDesc').textContent = desc || '';
    const okBtn = document.getElementById('confirmModalOk');
    okBtn.textContent = okLabel || 'Подтвердить';
    pendingConfirmCb = onOk || null;
    modal.classList.add('visible');
  }

  document.getElementById('confirmModalCancel').addEventListener('click', () => {
    pendingConfirmCb = null;
    document.getElementById('confirmModal').classList.remove('visible');
  });

  document.getElementById('confirmModalOk').addEventListener('click', async () => {
    const cb = pendingConfirmCb;
    pendingConfirmCb = null;
    document.getElementById('confirmModal').classList.remove('visible');
    if (cb) await cb();
  });

  function showNotice(el, text, isErr = false) {
    if (el) {
      el.textContent = text;
      if (isErr) el.classList.add('error-notice');
      else el.classList.remove('error-notice');
      el.classList.add('visible');
    }
    showToast(text, isErr);
  }

  function applyTheme(theme) {
    if (theme === 'light') {
      document.body.classList.add('light-theme');
    } else {
      document.body.classList.remove('light-theme');
    }
  }

  function renderDieStatus(installed) {
    const lbl = document.getElementById('dieStatusText');
    const btn = document.getElementById('installDieBtn');
    if (installed) {
      lbl.textContent = 'Компонент diec.exe установлен и используется при анализе файлов';
      btn.textContent = 'Установлен';
      btn.disabled = true;
    } else {
      lbl.textContent = 'Не установлен — нажмите для автоматической загрузки официальной портативной сборки';
      btn.textContent = 'Скачать автоматически';
      btn.disabled = false;
    }
  }

  function renderIlspyStatus(installed) {
    const lbl = document.getElementById('ilspyStatusText');
    const btn = document.getElementById('installIlspyBtn');
    if (!lbl || !btn) return;
    if (installed) {
      lbl.textContent = 'Компонент ilspycmd.exe установлен и готов к декомпиляции .NET';
      btn.textContent = 'Установлен';
      btn.disabled = true;
    } else {
      lbl.textContent = 'Не установлен — нажмите для автоматической загрузки ilspycmd (.NET win-x64)';
      btn.textContent = 'Скачать автоматически';
      btn.disabled = false;
    }
  }

  function renderSettingsState(st) {
    currentSettings = st || currentSettings;
    document.getElementById('optScanMem').checked = !!currentSettings.scan_memory;
    document.getElementById('optDeepScan').checked = !!currentSettings.deep_scan;
    document.getElementById('optDumpMem').checked = !!currentSettings.dump_memory;
    const useIlspyEl = document.getElementById('optUseIlspy');
    if (useIlspyEl) useIlspyEl.checked = currentSettings.use_ilspy !== false;
    document.getElementById('optAnonTelemetry').checked = currentSettings.anon_telemetry !== false;
    document.getElementById('optWatchdog').checked = !!currentSettings.watchdog_enabled;
    document.getElementById('optTheme').value = currentSettings.theme === 'light' ? 'light' : 'dark';
    applyTheme(currentSettings.theme);
    renderExclusions();
  }

  function renderDbInfo(info) {
    if (!info) return;
    document.getElementById('dbInfoText').textContent =
      `YARA-правил RAT: ${info.yara_rules} • Индикаторов C2 IP: ${info.c2_ips}`;
  }

  function renderExclusions() {
    const box = document.getElementById('exclusionsList');
    const items = currentSettings.exclusions || [];
    if (items.length === 0) {
      box.innerHTML = '<div class="setting-desc" style="padding: 4px 0;">Список исключений пуст.</div>';
      return;
    }
    box.innerHTML = items.map((p, idx) => {
      const s = String(p || '');
      let labelHtml = esc(s);
      if (s.toLowerCase().startsWith('sha256:')) {
        const parts = s.split('|');
        const hex = (parts[0] || '').trim().slice(7);
        const fname = (parts[1] || '').trim();
        labelHtml = `<span style="display:inline-block;padding:2px 6px;border-radius:4px;background:rgba(56,189,248,0.14);color:#38bdf8;font-size:11px;font-weight:700;margin-right:8px;">SHA-256</span>` +
                    (fname ? `<strong>${esc(fname)}</strong> ` : '') +
                    `<span style="color:var(--text-muted);font-size:11px;">${esc(hex.slice(0, 16))}…${esc(hex.slice(-8))}</span>`;
      }
      return `
      <div class="excl-item">
        <div class="threat-path" style="margin:0; flex:1; min-width:180px;">${labelHtml}</div>
        <button class="btn btn-sm excl-remove-btn" data-idx="${idx}">Убрать</button>
      </div>`;
    }).join('');
  }

  async function pushSettingsChange() {
    currentSettings.scan_memory = document.getElementById('optScanMem').checked;
    currentSettings.deep_scan = document.getElementById('optDeepScan').checked;
    currentSettings.dump_memory = document.getElementById('optDumpMem').checked;
    const useIlspyEl = document.getElementById('optUseIlspy');
    if (useIlspyEl) currentSettings.use_ilspy = !!useIlspyEl.checked;
    currentSettings.anon_telemetry = document.getElementById('optAnonTelemetry').checked;
    currentSettings.watchdog_enabled = document.getElementById('optWatchdog').checked;
    currentSettings.theme = document.getElementById('optTheme').value;
    applyTheme(currentSettings.theme);
    await window.pywebview.api.save_settings(currentSettings);
  }

  async function checkIntelUpdates(manual = false) {
    try {
      const upd = await window.pywebview.api.check_intel_updates();
      const banner = document.getElementById('intelUpdateBanner');
      const txt = document.getElementById('intelUpdateText');
      const appBtn = document.getElementById('appUpdateBtn');
      const nowBtn = document.getElementById('intelUpdateNowBtn');
      if (upd && upd.has_updates) {
        const parts = [];
        if (upd.app_update) {
          parts.push(`новая версия ${upd.app_update.version}`);
          pendingAppReleaseUrl = upd.app_update.url || '';
          pendingAppReleaseSha256 = upd.app_update.sha256 || '';
          appBtn.textContent = pendingAppReleaseSha256 ? 'Обновить сейчас' : 'Скачать релиз';
          appBtn.style.display = pendingAppReleaseUrl ? 'inline-flex' : 'none';
        } else {
          pendingAppReleaseUrl = '';
          pendingAppReleaseSha256 = '';
          appBtn.style.display = 'none';
        }
        if (upd.yar_update) parts.push('кастомные правила YARA');
        if (upd.c2_new_count > 0) parts.push(`+${upd.c2_new_count} C2 IP`);
        nowBtn.style.display = (upd.yar_update || upd.c2_new_count > 0) ? 'inline-flex' : 'none';
        txt.textContent = `Доступно обновление (${parts.join(', ')}).`;
        banner.classList.add('visible');
        if (manual) showToast(`Найдено обновление: ${parts.join(', ')}`);
      } else {
        banner.classList.remove('visible');
        if (manual) showToast('Установлены актуальные базы и последняя версия ПО.');
      }
    } catch (e) {
      if (manual) showToast('Не удалось проверить обновления.', true);
    }
  }

  async function initApp() {
    if (!window.pywebview || !window.pywebview.api) return;
    const st = await window.pywebview.api.get_app_state();
    appIsAdmin = !!st.is_admin;
    const btn = document.getElementById('adminBtn');
    if (appIsAdmin) {
      btn.textContent = 'Права администратора';
      btn.classList.add('is-admin');
    } else {
      btn.textContent = 'Запустить от администратора';
      btn.title = 'Перезапуск с правами администратора для доступа к системным службам и WMI';
    }
    renderSettingsState(st.settings);
    renderDbInfo(st.db_info);
    renderDieStatus(!!st.die_installed);
    renderIlspyStatus(!!st.ilspy_installed);
    window.pywebview.api.ping_anonymous_counter();
    checkIntelUpdates();
    await window.syncWatchdogFindings(false);
  }

  function applyScanResult(res, switchToScanTab = false) {
    const icon = document.getElementById('scanIcon');
    const title = document.getElementById('scanTitle');
    const sub = document.getElementById('scanSub');
    const wrap = document.getElementById('findingsWrap');
    const btn = document.getElementById('startScanBtn');
    const exportBtn = document.getElementById('exportReportBtn');

    if (switchToScanTab) {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === 'scan'));
      document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-scan'));
    }

    currentFindings = (res.findings || []).map(f => ({ ...f, _selected: true }));
    activeFindingFilter = 'all';
    lastScannedFolder = res.scanned_folder || '';
    lastElapsedSec = Number(res.elapsed_sec || 0);
    if (btn) btn.textContent = 'Проверить повторно';
    if (exportBtn) exportBtn.style.display = 'inline-flex';
    if (currentFindings.length === 0) {
      icon.className = 'status-circle safe';
      icon.innerHTML = '&#10003;';
      title.textContent = 'Угроз не обнаружено';
      const checkedNote = res.checked_count > 0 ? `Проверено объектов: ${res.checked_count} • ` : '';
      sub.textContent = res.scanned_folder
        ? `В выбранной папке угроз не найдено (${checkedNote}${lastElapsedSec} сек).`
        : `Активных RAT и следов закрепления в системе не найдено (${checkedNote}${lastElapsedSec} сек).`;
      wrap.style.display = 'none';
    } else {
      icon.className = 'status-circle danger';
      icon.textContent = String(currentFindings.length);
      title.textContent = `Обнаружено угроз: ${currentFindings.length}`;
      const checkedPrefix = res.checked_count > 0 ? `Проверено объектов: ${res.checked_count}. ` : '';
      sub.textContent = res.from_watchdog
        ? 'Найдено фоновой проверкой Watchdog — проверьте отмеченные объекты перед очисткой.'
        : `${checkedPrefix}Отметьте нужные позиции — процессы будут остановлены, а файлы перенесены в карантин.`;
      renderFindings();
      wrap.style.display = 'block';
    }
  }

  window.syncWatchdogFindings = async function(switchToScanTab = false) {
    if (!window.pywebview || !window.pywebview.api || !window.pywebview.api.get_watchdog_scan) return;
    try {
      const scanBtn = document.getElementById('startScanBtn');
      if (scanBtn && scanBtn.disabled) return;
      const wd = await window.pywebview.api.get_watchdog_scan();
      if (wd && wd.ok && Array.isArray(wd.findings) && wd.findings.length > 0) {
        applyScanResult(wd, !!switchToScanTab);
      } else if (switchToScanTab) {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === 'scan'));
        document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-scan'));
      }
    } catch (e) {}
  };

  async function startScan(customFolder = false, presetFolder = '') {
    const btn = document.getElementById('startScanBtn');
    const folderBtn = document.getElementById('scanFolderBtn');
    const cancelBtn = document.getElementById('cancelScanBtn');
    const prog = document.getElementById('scanProgress');
    const icon = document.getElementById('scanIcon');
    const title = document.getElementById('scanTitle');
    const sub = document.getElementById('scanSub');
    const wrap = document.getElementById('findingsWrap');
    const notice = document.getElementById('cleanNotice');

    if (btn.disabled) return;
    notice.classList.remove('visible');
    btn.disabled = true;
    if (folderBtn) folderBtn.disabled = true;
    cancelBtn.disabled = false;
    cancelBtn.style.display = 'inline-flex';
    prog.classList.add('visible');
    const barFill = prog.querySelector('.progress-bar-fill');
    if (barFill) { barFill.style.animation = 'none'; barFill.style.width = '10%'; }
    wrap.style.display = 'none';
    icon.className = 'status-circle';
    icon.innerHTML = '&#8987;';
    title.textContent = customFolder ? 'Проверка выбранной папки...' : 'Идёт сканирование...';
    sub.textContent = customFolder
      ? 'Выбор директории и запуск быстрого статического анализа...'
      : 'Подготовка модулей анализа и YARA-правил...';

    const res = customFolder
      ? await window.pywebview.api.scan_custom_folder(presetFolder || '')
      : await window.pywebview.api.run_scan();
    btn.disabled = false;
    if (folderBtn) folderBtn.disabled = false;
    cancelBtn.style.display = 'none';
    prog.classList.remove('visible');
    if (barFill) { barFill.style.animation = ''; barFill.style.width = ''; }
    btn.textContent = 'Проверить повторно';

    if (res && res.cancelled) {
      icon.className = 'status-circle';
      icon.innerHTML = '&#10003;';
      title.textContent = customFolder ? 'Проверка системы на RAT' : 'Проверка отменена';
      sub.textContent = customFolder
        ? 'Проверяет ОЗУ процессов, скрытые рабочие столы HVNC, системные мьютексы, сетевые соединения и автозагрузку на наличие RAT.'
        : 'Сканирование остановлено пользователем.';
      return;
    }

    if (!res.ok) {
      icon.className = 'status-circle danger';
      icon.textContent = '!';
      title.textContent = 'Ошибка сканирования';
      sub.textContent = res.error || 'Не удалось получить отчёт от движка.';
      return;
    }

    applyScanResult(res, false);
  }

  window.triggerScanFromTray = function() {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === 'scan'));
    document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-scan'));
    startScan();
  };

  window.updateScanProgress = function(text, pct) {
    const sub = document.getElementById('scanSub');
    const barFill = document.querySelector('#scanProgress .progress-bar-fill');
    if (sub && text) sub.textContent = text;
    if (barFill && typeof pct === 'number') barFill.style.width = Math.max(8, Math.min(98, pct)) + '%';
  };

  window.updateCleanProgress = function(text, pct) {
    const txt = document.getElementById('cleanProgressText');
    const barFill = document.querySelector('#cleanProgress .progress-bar-fill');
    if (txt && text) txt.textContent = text;
    if (barFill && typeof pct === 'number') barFill.style.width = Math.max(6, Math.min(98, pct)) + '%';
  };

  function findingFilterGroup(cat) {
    if (cat === 'rat_memory_payload' || cat === 'rat_mem_injection' || cat === 'amsi_etw_bypass' ||
        cat === 'hvnc_hidden_desktop' || cat === 'rat_hvnc_desktop' || cat === 'rat_mutex_or_pipe' ||
        cat === 'rat_mutex_ipc' || cat === 'critical_proc_bsod' || cat === 'winlocker_threat') return 'mem';
    if (cat === 'rat_network_c2') return 'net';
    if (cat === 'bootkit_integrity') return 'boot';
    return 'persist';
  }

  function updateFilterPillsUi() {
    const counts = { all: currentFindings.length, mem: 0, persist: 0, net: 0, boot: 0 };
    for (const f of currentFindings) counts[findingFilterGroup(f.category)]++;
    const labels = {
      all: 'Все',
      mem: 'Память / HVNC',
      persist: 'Автозагрузка и файлы',
      net: 'Сеть C2',
      boot: 'Буткит / Ядро',
    };
    document.querySelectorAll('#findingsFilters .filter-pill').forEach(p => {
      const fk = p.dataset.filter;
      p.classList.toggle('active', fk === activeFindingFilter);
      p.textContent = `${labels[fk] || fk} (${counts[fk] || 0})`;
      p.style.display = (fk === 'all' || (counts[fk] || 0) > 0) ? 'inline-flex' : 'none';
    });
  }

  function renderFindings() {
    const list = document.getElementById('findingsList');
    document.getElementById('findingsCountLabel').textContent = `Найденные объекты (${currentFindings.length})`;
    const hasBootkit = currentFindings.some(f => f.category === 'bootkit_integrity');
    const bootBtn = document.getElementById('bootRemediateBtn');
    if (bootBtn) bootBtn.style.display = hasBootkit ? 'inline-flex' : 'none';
    updateFilterPillsUi();

    const visible = [];
    currentFindings.forEach((f, idx) => {
      if (activeFindingFilter === 'all' || findingFilterGroup(f.category) === activeFindingFilter) {
        visible.push({ f, idx });
      }
    });

    const toggleBtn = document.getElementById('toggleSelectAllBtn');
    if (toggleBtn) {
      const allVisChecked = visible.length > 0 && visible.every(x => x.f._selected !== false);
      toggleBtn.textContent = allVisChecked ? 'Снять все' : 'Выбрать все';
    }

    if (visible.length === 0) {
      list.innerHTML = '<div class="card empty-note">Нет угроз в выбранной категории.</div>';
      return;
    }

    list.innerHTML = visible.map(({ f, idx }) => {
      const canBlockC2 = f.category === 'rat_network_c2';
      const hasFile = !!(f.file_path && f.file_path.trim());
      const sev = String(f.severity || 'HIGH').toUpperCase();
      const sevLow = sev === 'CRITICAL' ? 'critical' : (sev === 'MEDIUM' ? 'medium' : 'high');
      const sevRu = sev === 'CRITICAL' ? 'Критический риск' : (sev === 'MEDIUM' ? 'Средний риск' : 'Высокий риск');
      const checkedAttr = f._selected !== false ? 'checked' : '';
      return `
      <div class="threat-item sev-${sevLow}">
        <input type="checkbox" class="threat-cb" data-idx="${idx}" ${checkedAttr}>
        <div class="threat-body">
          <div class="threat-top">
            <span class="threat-title">${esc(f.title)}</span>
            <span class="threat-meta-pill sev-${sevLow}">${esc(sevRu)}</span>
          </div>
          <div class="threat-path">${esc(f.target)}</div>
          <div class="threat-details-box" data-details-idx="${idx}">
            ${f.family ? `<div style="margin-bottom:4px;"><strong>Семейство:</strong> ${esc(f.family)}</div>` : ''}
            <div>${esc(f.reason || 'Подозрительная активность по эвристике/сигнатурам.')}</div>
          </div>
          <div class="threat-footer">
            <button type="button" class="btn-ghost threat-details-toggle" data-idx="${idx}">Подробнее ▾</button>
            <div class="threat-actions">
              ${hasFile ? `<button type="button" class="btn-ghost inspect-finding-btn" data-idx="${idx}">Разобрать файл</button>` : ''}
              ${canBlockC2 ? `<button type="button" class="btn-ghost block-c2-btn" data-idx="${idx}">Заблокировать C2</button>` : ''}
              <button type="button" class="btn-ghost add-excl-btn" data-idx="${idx}">В исключения</button>
            </div>
          </div>
        </div>
      </div>`;
    }).join('');
  }

  async function cleanSelected() {
    const checked = currentFindings
      .filter(f => f._selected !== false)
      .map(f => f.target)
      .filter(Boolean);

    if (checked.length === 0) {
      showToast('Выберите хотя бы один объект.', true);
      return;
    }

    const btn = document.getElementById('remediateBtn');
    const scanBtn = document.getElementById('startScanBtn');
    const folderBtn = document.getElementById('scanFolderBtn');
    const cleanProg = document.getElementById('cleanProgress');
    const cleanBar = cleanProg ? cleanProg.querySelector('.progress-bar-fill') : null;
    const cleanTxt = document.getElementById('cleanProgressText');
    btn.disabled = true;
    if (scanBtn) scanBtn.disabled = true;
    if (folderBtn) folderBtn.disabled = true;
    btn.textContent = 'Очистка...';
    if (cleanProg) cleanProg.classList.add('visible');
    if (cleanBar) { cleanBar.style.animation = 'none'; cleanBar.style.width = '8%'; }
    if (cleanTxt) cleanTxt.textContent = 'Инициализация нейтрализации угроз...';

    const res = await window.pywebview.api.clean_selected(checked);
    btn.disabled = false;
    if (scanBtn) scanBtn.disabled = false;
    if (folderBtn) folderBtn.disabled = false;
    btn.textContent = 'Обезвредить выбранные';
    if (cleanProg) cleanProg.classList.remove('visible');
    if (cleanBar) { cleanBar.style.animation = ''; cleanBar.style.width = ''; }

    const notice = document.getElementById('cleanNotice');
    if (res.ok) {
      showNotice(notice, `Обезврежено объектов: ${res.remediated_count} из ${res.total_actions}. Повторная проверка...`);
      await new Promise(r => setTimeout(r, 1500));
      if (lastScannedFolder) {
        await startScan(true, lastScannedFolder);
      } else {
        await startScan(false);
      }
    } else {
      showNotice(notice, res.error || 'Не удалось выполнить очистку.', true);
    }
  }

  function renderFileInspectionResult(res) {
    const card = document.getElementById('fileResultCard');
    const notice = document.getElementById('fileSubmitNotice');
    card.style.display = 'block';

    if (!res.ok) {
      card.innerHTML = `<div class="verdict-banner danger">Ошибка при разборе файла</div>
                        <div class="threat-reason">${esc(res.error)}</div>`;
      return;
    }

    let bannerClass = 'safe';
    let bannerText = 'Чисто — известных признаков RAT не обнаружено';
    if (res.verdict === 'CONFIRMED_WINLOCKER') {
      bannerClass = 'danger';
      bannerText = 'Обнаружен Winlocker (блокировщик Windows)';
    } else if (res.verdict === 'CONFIRMED_RAT') {
      bannerClass = 'danger';
      bannerText = 'Обнаружен RAT (троян удалённого доступа)';
    } else if (res.verdict === 'SUSPICIOUS_RAT_STAGER') {
      bannerClass = 'danger';
      bannerText = 'Подозрительный загрузчик / стаб RAT';
    }

    const c2Text = (res.c2_list && res.c2_list.length)
      ? res.c2_list.join(', ')
      : 'Не обнаружен';
    const dieText = (res.die_detects && res.die_detects.length)
      ? res.die_detects.join(' • ')
      : '';
    const sigText = (res.yara_hits && res.yara_hits.length) ? res.yara_hits.join(', ') : 'Нет совпадений';
    const hasCfg = res.extracted_config && Object.keys(res.extracted_config).length > 0;
    const cfgObj = res.extracted_config || {};
    const unlockPws = (cfgObj.unlock_passwords && cfgObj.unlock_passwords.length) ? cfgObj.unlock_passwords.join(' • ') : '';
    const unlockHashes = (cfgObj.unlock_hashes && cfgObj.unlock_hashes.length) ? cfgObj.unlock_hashes.join(' • ') : '';
    const lockMechs = (cfgObj.lock_mechanisms && cfgObj.lock_mechanisms.length) ? cfgObj.lock_mechanisms.join(', ') : '';

    const hasPath = !!(res.file_path && res.file_path.trim());
    const canQuar = hasPath && res.verdict !== 'CLEAN';

    card.innerHTML = `
      <div class="verdict-banner ${bannerClass}">
        <span>${bannerText}</span>
        <div class="q-actions">
          ${canQuar ? `<button id="quarantineFileBtn" class="btn btn-danger btn-sm">В карантин</button>` : ''}
          ${(res.c2_list && res.c2_list.length) ? `<button id="blockFileC2Btn" class="btn btn-danger btn-sm">Заблокировать C2</button>` : ''}
          <button id="copyIocBtn" class="btn btn-sm">Копировать IOC / SHA-256</button>
          <button id="copyFileReportBtn" class="btn btn-sm">Копировать сводку</button>
          <button id="sendFileSampleBtn" class="btn btn-sm">Отправить в облако на анализ</button>
        </div>
      </div>
      <div class="kv-row"><div class="kv-label">Файл</div><div class="kv-val">${esc(res.file_name)}</div></div>
      ${res.inner_file ? `<div class="kv-row"><div class="kv-label">Объект в архиве</div><div class="kv-val">${esc(res.inner_file)}</div></div>` : ''}
      <div class="kv-row"><div class="kv-label">Размер</div><div class="kv-val">${res.size_mb} МБ</div></div>
      ${dieText ? `<div class="kv-row"><div class="kv-label">Формат / Упаковщик</div><div class="kv-val">${esc(dieText)}</div></div>` : ''}
      ${res.family ? `<div class="kv-row"><div class="kv-label">Семейство</div><div class="kv-val"><strong>${esc(res.family)}</strong></div></div>` : ''}
      ${unlockPws ? `<div class="kv-row"><div class="kv-label">Код / пароль разблокировки</div><div class="kv-val"><strong>${esc(unlockPws)}</strong></div></div>` : ''}
      ${unlockHashes ? `<div class="kv-row"><div class="kv-label">Хеш пароля разблокировки</div><div class="kv-val">${esc(unlockHashes)}</div></div>` : ''}
      ${lockMechs ? `<div class="kv-row"><div class="kv-label">Механизмы блокировки</div><div class="kv-val">${esc(lockMechs)}</div></div>` : ''}
      ${res.ilspy_used ? `<div class="kv-row"><div class="kv-label">Декомпиляция ILSpy</div><div class="kv-val">Выполнена (ilspycmd)</div></div>` : ''}
      <div class="kv-row"><div class="kv-label">Адрес C2</div><div class="kv-val">${esc(c2Text)}</div></div>
      ${res.csharp_preview ? `<details><summary>Декомпилированный C# код (ILSpy)</summary><pre>${esc(res.csharp_preview)}</pre></details>` : ''}
      <details>
        <summary>Техническая сводка и извлечённый конфиг</summary>
        <pre>${esc('SHA-256: ' + res.sha256 + '\nYARA: ' + sigText + (hasCfg ? '\n\nКонфигурация:\n' + JSON.stringify(res.extracted_config, null, 2) : ''))}</pre>
      </details>
    `;

    const quarFileBtn = document.getElementById('quarantineFileBtn');
    if (quarFileBtn && res.file_path) {
      quarFileBtn.addEventListener('click', () => {
        openConfirmModal(
          'Переместить в карантин?',
          `Файл «${res.file_name}» будет зашифрован и перенесён в карантин AntiRAT.`,
          'В карантин',
          async () => {
            quarFileBtn.disabled = true;
            quarFileBtn.textContent = 'Изоляция...';
            const qr = await window.pywebview.api.quarantine_inspected_file(res.file_path, res.family || '');
            if (qr && qr.ok) {
              quarFileBtn.textContent = 'В карантине';
              showNotice(notice, qr.message || 'Файл перемещён в карантин.');
            } else {
              quarFileBtn.disabled = false;
              quarFileBtn.textContent = 'В карантин';
              showNotice(notice, (qr && qr.error) || 'Не удалось изолировать файл.', true);
            }
          }
        );
      });
    }

    const copyIocBtn = document.getElementById('copyIocBtn');
    if (copyIocBtn) {
      copyIocBtn.addEventListener('click', async () => {
        const iocParts = [`SHA-256: ${res.sha256 || 'n/a'}`];
        if (res.c2_list && res.c2_list.length) iocParts.push(`C2: ${res.c2_list.join(', ')}`);
        const ok = await window.pywebview.api.copy_text(iocParts.join('\n'));
        if (ok && ok.ok) {
          copyIocBtn.textContent = 'Скопировано';
          showToast('IOC и SHA-256 скопированы.');
          setTimeout(() => { copyIocBtn.textContent = 'Копировать IOC / SHA-256'; }, 1600);
        }
      });
    }

    const copyBtn = document.getElementById('copyFileReportBtn');
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        const lines = [
          `AntiRAT v1.2 — Отчёт анализа файла`,
          `Файл: ${res.inner_file ? res.file_name + ' -> ' + res.inner_file : res.file_name} (${res.size_mb} МБ)`,
          `SHA-256: ${res.sha256}`,
          `Вердикт: ${bannerText}`,
        ];
        if (res.family) lines.push(`Семейство: ${res.family}`);
        if (dieText) lines.push(`Формат: ${dieText}`);
        lines.push(`C2: ${c2Text}`);
        lines.push(`YARA: ${sigText}`);
        const ok = await window.pywebview.api.copy_text(lines.join('\n'));
        if (ok && ok.ok) {
          copyBtn.textContent = 'Скопировано';
          setTimeout(() => { copyBtn.textContent = 'Копировать сводку'; }, 1600);
        }
      });
    }

    const blockC2Btn = document.getElementById('blockFileC2Btn');
    if (blockC2Btn && res.c2_list && res.c2_list.length) {
      blockC2Btn.addEventListener('click', async () => {
        blockC2Btn.disabled = true;
        const msgs = [];
        let anyOk = false;
        for (const ep of res.c2_list.slice(0, 4)) {
          const br = await window.pywebview.api.block_c2_endpoint(ep);
          if (br.ok) anyOk = true;
          msgs.push(br.message || br.error || ep);
        }
        blockC2Btn.textContent = anyOk ? 'Заблокировано' : 'Заблокировать C2';
        if (!anyOk) blockC2Btn.disabled = false;
        showNotice(notice, msgs.join(' | '), !anyOk);
      });
    }

    const sendBtn = document.getElementById('sendFileSampleBtn');
    if (sendBtn) {
      sendBtn.addEventListener('click', async () => {
        sendBtn.disabled = true;
        sendBtn.textContent = 'Отправка...';
        const up = await window.pywebview.api.submit_last_inspected_file();
        if (up.ok) {
          sendBtn.textContent = 'Отправлено';
          showNotice(notice, up.message || 'Образец отправлен в облако.');
        } else {
          sendBtn.disabled = false;
          sendBtn.textContent = 'Отправить в облако на анализ';
          showNotice(notice, up.error || 'Не удалось отправить файл.', true);
        }
      });
    }
  }

  async function pickFile() {
    const btn = document.getElementById('pickFileBtn');
    const prog = document.getElementById('fileProgress');
    const notice = document.getElementById('fileSubmitNotice');
    const pw = document.getElementById('zipPwInput').value;

    notice.classList.remove('visible');
    btn.disabled = true;
    prog.classList.add('visible');

    try {
      const res = await window.pywebview.api.pick_and_inspect_file(pw);
      if (!res || res.cancelled) return;
      renderFileInspectionResult(res);
    } catch (e) {
      showNotice(notice, 'Ошибка при выборе файла для анализа.', true);
    } finally {
      btn.disabled = false;
      prog.classList.remove('visible');
    }
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    const chunk = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += chunk) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunk)));
    }
    return btoa(parts.join(''));
  }

  async function handleDroppedFileObject(fileObj) {
    if (!fileObj || !window.pywebview || !window.pywebview.api) return;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === 'file'));
    document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-file'));

    const notice = document.getElementById('fileSubmitNotice');
    const btn = document.getElementById('pickFileBtn');
    const prog = document.getElementById('fileProgress');
    notice.classList.remove('visible');

    if (fileObj.size > 36 * 1024 * 1024) {
      showNotice(notice, 'Для файлов крупнее 36 МБ используйте кнопку «Выбрать файл».', true);
      return;
    }

    btn.disabled = true;
    prog.classList.add('visible');
    try {
      const ab = await fileObj.arrayBuffer();
      const b64 = arrayBufferToBase64(ab);
      const pw = document.getElementById('zipPwInput').value;
      const res = await window.pywebview.api.inspect_dropped_file(fileObj.name, b64, pw);
      renderFileInspectionResult(res);
    } catch (e) {
      showNotice(notice, 'Не удалось прочитать перетащенный файл.', true);
    } finally {
      btn.disabled = false;
      prog.classList.remove('visible');
    }
  }

  function renderQuarantineList() {
    const box = document.getElementById('quarantineList');
    const qInput = document.getElementById('quarantineSearchInput');
    const query = (qInput ? qInput.value : '').trim().toLowerCase();
    const clearBtn = document.getElementById('clearQuarBtn');

    clearBtn.style.display = allQuarantineItems.length > 0 ? 'inline-flex' : 'none';
    if (qInput) qInput.style.display = allQuarantineItems.length > 0 ? 'block' : 'none';

    if (allQuarantineItems.length === 0) {
      box.innerHTML = '<div class="card empty-note">Карантин пуст.</div>';
      return;
    }

    const filtered = query
      ? allQuarantineItems.filter(it =>
          `${it.type} ${it.family} ${it.target} ${it.timestamp}`.toLowerCase().includes(query)
        )
      : allQuarantineItems;

    if (filtered.length === 0) {
      box.innerHTML = '<div class="card empty-note">Совпадений в карантине не найдено.</div>';
      return;
    }

    box.innerHTML = filtered.map(it => `
      <div class="q-item">
        <div style="min-width:200px; flex:1;">
          <div class="threat-top">
            <span class="threat-title">${esc(it.type)}</span>
            ${it.family ? `<span class="badge badge-danger">${esc(it.family)}</span>` : ''}
            <span style="color:var(--muted); font-size:12px;">${esc(it.timestamp)}</span>
          </div>
          <div class="threat-path">${esc(it.target)}</div>
        </div>
        <div class="q-actions">
          ${it.is_file ? `<button class="btn btn-sm quar-submit-btn" data-id="${esc(it.id)}">Отправить на анализ</button>` : ''}
          <button class="btn btn-sm quar-restore-btn" data-id="${esc(it.id)}">Восстановить</button>
          <button class="btn btn-sm quar-delete-btn" data-id="${esc(it.id)}">Удалить</button>
        </div>
      </div>
    `).join('');
  }

  async function loadQuarantine() {
    const res = await window.pywebview.api.get_quarantine();
    allQuarantineItems = res.items || [];
    renderQuarantineList();
  }

  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
      const tab = btn.dataset.tab;
      document.getElementById('view-' + tab).classList.add('active');
      if (tab === 'quarantine') loadQuarantine();
    });
  });

  document.getElementById('adminBtn').addEventListener('click', async () => {
    if (!appIsAdmin) await window.pywebview.api.restart_as_admin();
  });

  document.getElementById('startScanBtn').addEventListener('click', () => startScan(false));
  const scanFolderBtn = document.getElementById('scanFolderBtn');
  if (scanFolderBtn) scanFolderBtn.addEventListener('click', () => startScan(true));
  document.getElementById('cancelScanBtn').addEventListener('click', async () => {
    const cbtn = document.getElementById('cancelScanBtn');
    cbtn.disabled = true;
    await window.pywebview.api.cancel_scan();
  });

  document.getElementById('findingsFilters').addEventListener('click', (ev) => {
    const pill = ev.target.closest('.filter-pill');
    if (!pill) return;
    activeFindingFilter = pill.dataset.filter || 'all';
    renderFindings();
  });

  document.getElementById('toggleSelectAllBtn').addEventListener('click', () => {
    const visibleItems = currentFindings.filter(
      f => activeFindingFilter === 'all' || findingFilterGroup(f.category) === activeFindingFilter
    );
    const shouldSelect = visibleItems.some(f => f._selected === false);
    for (const f of visibleItems) f._selected = shouldSelect;
    renderFindings();
  });

  document.getElementById('remediateBtn').addEventListener('click', cleanSelected);
  document.getElementById('bootRemediateBtn').addEventListener('click', () => {
    const checked = currentFindings.filter(f => f._selected !== false).map(f => f.target).filter(Boolean);
    if (checked.length === 0) return;
    openConfirmModal(
      'Лечение загрузочной области',
      'Подготовить отложенное удаление заблокированных драйверов / восстановление загрузчика и перезагрузить ПК через 5 секунд?',
      'Лечить и перезагрузить',
      async () => {
        const btn = document.getElementById('bootRemediateBtn');
        btn.disabled = true;
        btn.textContent = 'Настройка...';
        const res = await window.pywebview.api.remediate_bootkit_with_reboot(checked, true);
        btn.disabled = false;
        btn.textContent = 'Лечить с перезагрузкой';
        showNotice(document.getElementById('cleanNotice'), res.message || res.error || 'Готово.', !res.ok);
      }
    );
  });
  document.getElementById('pickFileBtn').addEventListener('click', pickFile);
  document.getElementById('refreshQuarBtn').addEventListener('click', loadQuarantine);
  document.getElementById('quarantineSearchInput').addEventListener('input', renderQuarantineList);
  document.getElementById('clearQuarBtn').addEventListener('click', () => {
    openConfirmModal(
      'Очистить весь карантин?',
      `Будет безвозвратно удалено объектов: ${allQuarantineItems.length}. Восстановить их после этого будет невозможно.`,
      'Очистить всё',
      async () => {
        const notice = document.getElementById('quarantineNotice');
        const res = await window.pywebview.api.clear_quarantine();
        showNotice(notice, res.message || 'Готово.', !res.ok);
        await loadQuarantine();
      }
    );
  });

  window.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    const dropCard = document.getElementById('fileDropCard');
    if (dropCard) dropCard.classList.add('drop-active');
  });

  window.addEventListener('dragleave', (ev) => {
    if (!ev.relatedTarget) {
      const dropCard = document.getElementById('fileDropCard');
      if (dropCard) dropCard.classList.remove('drop-active');
    }
  });

  window.addEventListener('drop', async (ev) => {
    ev.preventDefault();
    const dropCard = document.getElementById('fileDropCard');
    if (dropCard) dropCard.classList.remove('drop-active');
    if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length > 0) {
      await handleDroppedFileObject(ev.dataTransfer.files[0]);
    }
  });

  ['optScanMem', 'optDeepScan', 'optDumpMem', 'optUseIlspy', 'optAnonTelemetry', 'optWatchdog', 'optTheme'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('change', pushSettingsChange);
  });

  document.getElementById('exportReportBtn').addEventListener('click', async () => {
    const notice = document.getElementById('cleanNotice');
    const res = await window.pywebview.api.export_scan_report(currentFindings, lastElapsedSec);
    if (res && !res.cancelled) {
      showNotice(notice, res.message || res.error || 'Готово.', !res.ok);
    }
  });

  document.getElementById('findingsList').addEventListener('change', (ev) => {
    const cb = ev.target.closest('.threat-cb');
    if (!cb) return;
    const item = currentFindings[Number(cb.dataset.idx)];
    if (item) item._selected = !!cb.checked;
    const visibleItems = currentFindings.filter(
      f => activeFindingFilter === 'all' || findingFilterGroup(f.category) === activeFindingFilter
    );
    const toggleBtn = document.getElementById('toggleSelectAllBtn');
    if (toggleBtn && visibleItems.length) {
      toggleBtn.textContent = visibleItems.every(f => f._selected !== false) ? 'Снять все' : 'Выбрать все';
    }
  });

  document.getElementById('findingsList').addEventListener('click', async (ev) => {
    const detBtn = ev.target.closest('.threat-details-toggle');
    if (detBtn) {
      ev.preventDefault();
      ev.stopPropagation();
      const card = detBtn.closest('.threat-item');
      const box = card ? card.querySelector('.threat-details-box') : null;
      if (box) {
        const opened = box.classList.toggle('open');
        detBtn.textContent = opened ? 'Скрыть ▴' : 'Подробнее ▾';
      }
      return;
    }

    const inspBtn = ev.target.closest('.inspect-finding-btn');
    if (inspBtn) {
      ev.preventDefault();
      ev.stopPropagation();
      const item = currentFindings[Number(inspBtn.dataset.idx)];
      if (!item || !item.file_path) return;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === 'file'));
      document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-file'));
      const prog = document.getElementById('fileProgress');
      const notice = document.getElementById('fileSubmitNotice');
      notice.classList.remove('visible');
      prog.classList.add('visible');
      try {
        const pw = document.getElementById('zipPwInput').value;
        const r = await window.pywebview.api.inspect_path(item.file_path, pw);
        renderFileInspectionResult(r);
      } catch (e) {
        showNotice(notice, 'Не удалось разобрать выбранный файл.', true);
      } finally {
        prog.classList.remove('visible');
      }
      return;
    }

    const exclBtn = ev.target.closest('.add-excl-btn');
    if (exclBtn) {
      ev.preventDefault();
      ev.stopPropagation();
      const item = currentFindings[Number(exclBtn.dataset.idx)] || {};
      const rawTarget = item.target || '';
      const rawFilePath = item.file_path || '';
      exclBtn.disabled = true;
      const er = await window.pywebview.api.add_exclusion_path(rawTarget, rawFilePath);
      if (er && er.ok) {
        exclBtn.textContent = 'В исключениях';
        renderSettingsState(er.settings);
        showNotice(document.getElementById('cleanNotice'), `Добавлено в исключения: ${er.added}`);
      } else {
        exclBtn.disabled = false;
      }
      return;
    }
    const bBtn = ev.target.closest('.block-c2-btn');
    if (!bBtn) return;
    ev.preventDefault();
    ev.stopPropagation();
    const rawTarget = currentFindings[Number(bBtn.dataset.idx)]?.target || '';
    const ep = rawTarget.includes('->') ? rawTarget.split('->').pop().trim() : rawTarget.replace(/^DNS Cache:\s*/i, '').trim();
    bBtn.disabled = true;
    const br = await window.pywebview.api.block_c2_endpoint(ep);
    bBtn.textContent = br.ok ? 'Заблокировано' : 'Заблокировать C2';
    if (!br.ok) bBtn.disabled = false;
    showNotice(document.getElementById('cleanNotice'), br.message || br.error || 'Готово.', !br.ok);
  });

  document.getElementById('appUpdateBtn').addEventListener('click', async () => {
    if (!pendingAppReleaseUrl) return;
    const btn = document.getElementById('appUpdateBtn');
    const txt = document.getElementById('intelUpdateText');
    if (pendingAppReleaseSha256) {
      btn.disabled = true;
      btn.textContent = 'Загрузка...';
      const res = await window.pywebview.api.apply_app_update(pendingAppReleaseUrl, pendingAppReleaseSha256);
      if (!res.ok) {
        btn.disabled = false;
        btn.textContent = 'Обновить сейчас';
        txt.textContent = res.error || 'Не удалось применить обновление.';
      } else if (!res.opened_browser) {
        btn.textContent = 'Установка...';
        txt.textContent = res.message || 'Запущено тихое обновление.';
      }
    } else {
      await window.pywebview.api.open_release_url(pendingAppReleaseUrl);
    }
  });

  document.getElementById('repairWindowsBtn').addEventListener('click', async () => {
    const btn = document.getElementById('repairWindowsBtn');
    const notice = document.getElementById('settingsNotice');
    btn.disabled = true;
    btn.textContent = 'Исправление...';
    const res = await window.pywebview.api.repair_windows_system();
    btn.disabled = false;
    btn.textContent = 'Восстановить систему';
    showNotice(notice, res.message || res.error || 'Готово.', !res.ok);
  });

  document.getElementById('installDieBtn').addEventListener('click', async () => {
    const btn = document.getElementById('installDieBtn');
    const notice = document.getElementById('settingsNotice');
    btn.disabled = true;
    btn.textContent = 'Загрузка...';
    const res = await window.pywebview.api.install_external_tools();
    renderDieStatus(!!res.die_installed);
    showNotice(notice, res.message || 'Готово.', !res.ok);
  });

  const installIlspyBtn = document.getElementById('installIlspyBtn');
  if (installIlspyBtn) {
    installIlspyBtn.addEventListener('click', async () => {
      const notice = document.getElementById('settingsNotice');
      installIlspyBtn.disabled = true;
      installIlspyBtn.textContent = 'Загрузка...';
      const res = await window.pywebview.api.install_ilspy_tool();
      renderIlspyStatus(!!res.ilspy_installed);
      showNotice(notice, res.message || 'Готово.', !res.ok);
    });
  }

  document.getElementById('addExclFolderBtn').addEventListener('click', async () => {
    const res = await window.pywebview.api.add_exclusion_dialog('folder');
    if (res.ok) renderSettingsState(res.settings);
  });

  document.getElementById('addExclFileBtn').addEventListener('click', async () => {
    const res = await window.pywebview.api.add_exclusion_dialog('file');
    if (res.ok) renderSettingsState(res.settings);
  });

  document.getElementById('exclusionsList').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('.excl-remove-btn');
    if (!btn) return;
    const idx = Number(btn.dataset.idx);
    const targetPath = (currentSettings.exclusions || [])[idx];
    if (targetPath) {
      const res = await window.pywebview.api.remove_exclusion(targetPath);
      if (res.ok) renderSettingsState(res.settings);
    }
  });

  document.getElementById('quarantineList').addEventListener('click', async (ev) => {
    const notice = document.getElementById('quarantineNotice');
    const restoreBtn = ev.target.closest('.quar-restore-btn');
    if (restoreBtn) {
      const res = await window.pywebview.api.restore_quarantine_item(restoreBtn.dataset.id);
      showNotice(notice, res.message || (res.ok ? 'Объект восстановлен.' : res.error), !res.ok);
      await loadQuarantine();
      return;
    }

    const deleteBtn = ev.target.closest('.quar-delete-btn');
    if (deleteBtn) {
      const res = await window.pywebview.api.delete_quarantine_item(deleteBtn.dataset.id);
      showNotice(notice, res.message || (res.ok ? 'Объект удалён.' : res.error), !res.ok);
      await loadQuarantine();
      return;
    }

    const submitBtn = ev.target.closest('.quar-submit-btn');
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = 'Отправка...';
      const res = await window.pywebview.api.submit_quarantine_item(submitBtn.dataset.id);
      if (res.ok) {
        submitBtn.textContent = 'Отправлено';
        showNotice(notice, res.message || 'Образец из карантина отправлен на анализ.');
      } else {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Отправить на анализ';
        showNotice(notice, res.error || 'Не удалось отправить образец.', true);
      }
    }
  });

  document.getElementById('checkUpdatesNowBtn').addEventListener('click', async () => {
    const btn = document.getElementById('checkUpdatesNowBtn');
    btn.disabled = true;
    btn.textContent = 'Проверка...';
    await checkIntelUpdates(true);
    btn.disabled = false;
    btn.textContent = 'Проверить обновления';
  });

  document.getElementById('updateDbBtn').addEventListener('click', async () => {
    const btn = document.getElementById('updateDbBtn');
    const notice = document.getElementById('settingsNotice');
    btn.disabled = true;
    btn.textContent = 'Обновление...';
    const res = await window.pywebview.api.update_databases();
    btn.disabled = false;
    btn.textContent = 'Обновить базы';
    if (res.db_info) renderDbInfo(res.db_info);
    if (res.ok) document.getElementById('intelUpdateBanner').classList.remove('visible');
    showNotice(notice, res.message || res.error || 'Готово.', !res.ok);
  });

  document.getElementById('intelUpdateNowBtn').addEventListener('click', async () => {
    const btn = document.getElementById('intelUpdateNowBtn');
    const banner = document.getElementById('intelUpdateBanner');
    const txt = document.getElementById('intelUpdateText');
    btn.disabled = true;
    btn.textContent = 'Обновление...';
    const res = await window.pywebview.api.update_databases();
    btn.disabled = false;
    btn.textContent = 'Обновить сейчас';
    if (res.db_info) renderDbInfo(res.db_info);
    if (res.ok) {
      banner.classList.remove('visible');
      showNotice(document.getElementById('cleanNotice'), res.message || 'Базы успешно обновлены.');
    } else {
      txt.textContent = res.error || res.message || 'Не удалось обновить базы.';
    }
  });

  document.getElementById('intelUpdateDismissBtn').addEventListener('click', () => {
    document.getElementById('intelUpdateBanner').classList.remove('visible');
  });

  window.addEventListener('pywebviewready', initApp);
</script>
</body>
</html>
"""


