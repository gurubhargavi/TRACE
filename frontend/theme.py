"""TRACE Command Center dual Dark/Light design system and safe HTML renderers."""

from __future__ import annotations

import html
from typing import Iterable, Literal

ThemeMode = Literal["dark", "light"]

# Backward-compatible default dark tokens for existing callers
COLORS = {
    "bg_deep": "#060b16",
    "bg_panel": "#0c1425",
    "bg_elevated": "#111c33",
    "border": "rgba(148, 163, 184, 0.16)",
    "border_strong": "rgba(56, 189, 248, 0.35)",
    "text_primary": "#e8eef8",
    "text_secondary": "#94a3b8",
    "text_muted": "#64748b",
    "cyan": "#22d3ee",
    "blue": "#38bdf8",
    "indigo": "#818cf8",
    "violet": "#a78bfa",
    "emerald": "#10b981",
    "amber": "#f59e0b",
    "crimson": "#f43f5e",
    "slate": "#64748b",
}

LIGHT_COLORS = {
    "bg_deep": "#f4f7fb",
    "bg_panel": "#ffffff",
    "bg_elevated": "#edf2f7",
    "border": "#d6dfeb",
    "border_strong": "rgba(2, 132, 199, 0.42)",
    "text_primary": "#0f172a",
    "text_secondary": "#334155",
    "text_muted": "#475569",
    "cyan": "#0369a1",
    "blue": "#1d4ed8",
    "indigo": "#4338ca",
    "violet": "#6d28d9",
    "emerald": "#047857",
    "amber": "#b45309",
    "crimson": "#b91c1c",
    "slate": "#475569",
}

SEVERITY_COLORS: dict[str, str] = {
    "SEV-1": "#f43f5e",
    "SEV-2": "#e11d48",
    "SEV-3": "#f59e0b",
    "SEV-4": "#38bdf8",
    "INFORMATIONAL": "#10b981",
}

SEVERITY_COLORS_LIGHT: dict[str, str] = {
    "SEV-1": "#be123c",
    "SEV-2": "#dc2626",
    "SEV-3": "#b45309",
    "SEV-4": "#0284c7",
    "INFORMATIONAL": "#047857",
}

SEVERITY_BG_DARK: dict[str, str] = {
    "SEV-1": "rgba(244, 63, 94, 0.16)",
    "SEV-2": "rgba(251, 113, 133, 0.15)",
    "SEV-3": "rgba(245, 158, 11, 0.15)",
    "SEV-4": "rgba(56, 189, 248, 0.14)",
    "INFORMATIONAL": "rgba(16, 185, 129, 0.14)",
}

SEVERITY_BG_LIGHT: dict[str, str] = {
    "SEV-1": "rgba(190, 18, 60, 0.10)",
    "SEV-2": "rgba(220, 38, 38, 0.10)",
    "SEV-3": "rgba(217, 119, 6, 0.11)",
    "SEV-4": "rgba(2, 132, 199, 0.10)",
    "INFORMATIONAL": "rgba(5, 150, 105, 0.10)",
}

_STATUS_KEY_MAP = {
    "connected": "emerald",
    "partial": "amber",
    "unavailable": "crimson",
    "normal": "emerald",
    "healthy": "emerald",
    "failing": "crimson",
    "degraded": "amber",
    "confirmed_incident": "crimson",
    "potential_incident": "amber",
    "anomaly": "amber",
    "insufficient_evidence": "indigo",
    "classified": "cyan",
    "ambiguous": "amber",
    "unknown": "slate",
    "evidence_consistent": "cyan",
    "no_issue_indicated": "emerald",
    "conflicting": "crimson",
    "inconclusive": "indigo",
    "probable": "cyan",
    "possible": "blue",
    "supported": "emerald",
    "high": "emerald",
    "medium": "amber",
    "low": "crimson",
    "succeeded": "emerald",
    "failed": "crimson",
    "supporting": "emerald",
    "contradicting": "crimson",
}


def normalize_theme(theme: str | None) -> ThemeMode:
    if isinstance(theme, str) and theme.strip().casefold() == "light":
        return "light"
    return "dark"


def get_palette(theme: str = "dark") -> dict[str, str]:
    return LIGHT_COLORS if normalize_theme(theme) == "light" else COLORS


def esc(value: object) -> str:
    """Escape arbitrary untrusted values before placing inside HTML."""
    return html.escape("" if value is None else str(value), quote=True)


def status_color(value: str | None, theme: str = "dark") -> str:
    palette = get_palette(theme)
    if not value:
        return palette["slate"]
    token = _STATUS_KEY_MAP.get(value.strip().casefold(), "blue")
    return palette[token]


def severity_color(level: str | None, theme: str = "dark") -> str:
    palette = get_palette(theme)
    if not level:
        return palette["slate"]
    mapping = SEVERITY_COLORS_LIGHT if normalize_theme(theme) == "light" else SEVERITY_COLORS
    return mapping.get(level.strip().upper(), palette["slate"])


def custom_css(theme: str = "dark") -> str:
    """Return complete enterprise CSS for either dark or light mode."""
    mode = normalize_theme(theme)
    if mode == "light":
        v = {
            "app_bg": (
                "radial-gradient(1100px 520px at 8% -5%, rgba(2, 132, 199, 0.06), transparent 60%),"
                "radial-gradient(900px 460px at 92% 0%, rgba(79, 70, 229, 0.05), transparent 58%),"
                "linear-gradient(180deg, #f8fafc 0%, #f1f5f9 100%)"
            ),
            "header_bg": "rgba(248, 250, 252, 0.92)",
            "header_border": "#e2e8f0",
            "toolbar_icon": "#334155",
            "text": "#0f172a",
            "text_sec": "#334155",
            "text_mut": "#475569",
            "h1_grad": "linear-gradient(90deg, #0f172a 0%, #0369a1 62%, #4338ca 100%)",
            "surface": "#ffffff",
            "surface_alt": "#f8fafc",
            "surface_elev": "#eef2f7",
            "border": "#d6dfeb",
            "border_hover": "#93c5fd",
            "tab_bg": "#e9eff6",
            "tab_text": "#334155",
            "tab_hover_bg": "#dce6f2",
            "tab_active_bg": "#ffffff",
            "tab_active_text": "#0f172a",
            "tab_active_border": "#0284c7",
            "tab_shadow": "0 1px 4px rgba(15, 23, 42, 0.08)",
            "btn_bg": "linear-gradient(135deg, #0284c7, #2563eb)",
            "btn_border": "#0369a1",
            "btn_text": "#ffffff",
            "btn_shadow": "0 2px 8px rgba(2, 132, 199, 0.22)",
            "btn_disabled_bg": "#e2e8f0",
            "btn_disabled_text": "#475569",
            "btn_disabled_border": "#cbd5e1",
            "card_shadow": "0 2px 10px rgba(15, 23, 42, 0.05), 0 1px 2px rgba(15, 23, 42, 0.03)",
            "banner_bg": "#ffffff",
            "banner_border": "#d6dfeb",
            "excerpt_bg": "#f1f5f9",
            "excerpt_text": "#0f172a",
            "section_title": "#0369a1",
            "arrow": "#475569",
            "ro_bg": "rgba(5, 150, 105, 0.11)",
            "ro_border": "rgba(5, 150, 105, 0.36)",
            "ro_text": "#065f46",
            "input_bg": "#ffffff",
            "input_text": "#0f172a",
            "input_border": "#cbd5e1",
            "radio_accent": "#0284c7",
            "toggle_off_bg": "#cbd5e1",
            "toggle_on_bg": "#0284c7",
            "alert_info_bg": "#eff6ff",
            "alert_info_border": "#bfdbfe",
            "alert_info_text": "#1e3a8a",
            "alert_warn_bg": "#fffbeb",
            "alert_warn_border": "#fde68a",
            "alert_warn_text": "#92400e",
            "alert_err_bg": "#fef2f2",
            "alert_err_border": "#fecaca",
            "alert_err_text": "#991b1b",
            "alert_ok_bg": "#ecfdf5",
            "alert_ok_border": "#a7f3d0",
            "alert_ok_text": "#065f46",
            "flow_active_bg": "rgba(2, 132, 199, 0.10)",
            "flow_active_border": "#0284c7",
            "flow_warn_bg": "rgba(217, 119, 6, 0.10)",
            "flow_warn_border": "#d97706",
            "flow_alert_bg": "rgba(220, 38, 38, 0.09)",
            "flow_alert_border": "#dc2626",
            "flow_ok_bg": "rgba(5, 150, 105, 0.09)",
            "flow_ok_border": "#059669",
            "chart_head_bg": "#ffffff",
            "mono_accent": "#0369a1",
            "json_key": "#0f172a",
            "json_str": "#0369a1",
            "json_num": "#047857",
            "json_bool": "#6d28d9",
            "json_brace": "#475569",
            "tooltip_bg": "#0f172a",
            "tooltip_text": "#f8fafc",
            "tooltip_border": "#334155",
            "color_scheme": "light",
        }
    else:
        v = {
            "app_bg": (
                "radial-gradient(1200px 600px at 8% -5%, rgba(34, 211, 238, 0.08), transparent 60%),"
                "radial-gradient(1000px 550px at 92% 0%, rgba(129, 140, 248, 0.09), transparent 58%),"
                "radial-gradient(900px 500px at 50% 105%, rgba(56, 189, 248, 0.05), transparent 60%),"
                "linear-gradient(180deg, #050a14 0%, #070d1b 50%, #060b16 100%)"
            ),
            "header_bg": "rgba(6, 11, 22, 0.88)",
            "header_border": "rgba(148, 163, 184, 0.12)",
            "toolbar_icon": "#cbd5e1",
            "text": "#e8eef8",
            "text_sec": "#cbd5e1",
            "text_mut": "#94a3b8",
            "h1_grad": "linear-gradient(90deg, #f1f5f9 0%, #38bdf8 55%, #a78bfa 100%)",
            "surface": "rgba(12, 20, 37, 0.84)",
            "surface_alt": "rgba(15, 25, 46, 0.72)",
            "surface_elev": "rgba(17, 28, 51, 0.90)",
            "border": "rgba(148, 163, 184, 0.17)",
            "border_hover": "rgba(56, 189, 248, 0.42)",
            "tab_bg": "rgba(12, 20, 37, 0.78)",
            "tab_text": "#94a3b8",
            "tab_hover_bg": "rgba(56, 189, 248, 0.09)",
            "tab_active_bg": "linear-gradient(135deg, rgba(34, 211, 238, 0.18), rgba(129, 140, 248, 0.16))",
            "tab_active_text": "#f0f9ff",
            "tab_active_border": "rgba(34, 211, 238, 0.42)",
            "tab_shadow": "0 0 18px rgba(34, 211, 238, 0.10)",
            "btn_bg": "linear-gradient(135deg, rgba(14, 116, 144, 0.72), rgba(67, 56, 202, 0.62))",
            "btn_border": "rgba(56, 189, 248, 0.45)",
            "btn_text": "#f0f9ff",
            "btn_shadow": "0 4px 16px rgba(2, 6, 23, 0.45)",
            "btn_disabled_bg": "rgba(30, 41, 59, 0.55)",
            "btn_disabled_text": "#94a3b8",
            "btn_disabled_border": "rgba(148, 163, 184, 0.22)",
            "card_shadow": "0 8px 26px rgba(2, 6, 23, 0.36)",
            "banner_bg": "linear-gradient(110deg, rgba(13, 22, 41, 0.90), rgba(15, 23, 42, 0.80))",
            "banner_border": "rgba(56, 189, 248, 0.24)",
            "excerpt_bg": "rgba(5, 10, 20, 0.88)",
            "excerpt_text": "#cbd5e1",
            "section_title": "#38bdf8",
            "arrow": "#64748b",
            "ro_bg": "rgba(16, 185, 129, 0.12)",
            "ro_border": "rgba(16, 185, 129, 0.38)",
            "ro_text": "#6ee7b7",
            "input_bg": "#0c1425",
            "input_text": "#e8eef8",
            "input_border": "rgba(148, 163, 184, 0.26)",
            "radio_accent": "#22d3ee",
            "toggle_off_bg": "rgba(148, 163, 184, 0.28)",
            "toggle_on_bg": "#22d3ee",
            "alert_info_bg": "rgba(14, 116, 144, 0.18)",
            "alert_info_border": "rgba(56, 189, 248, 0.34)",
            "alert_info_text": "#e0f2fe",
            "alert_warn_bg": "rgba(180, 83, 9, 0.20)",
            "alert_warn_border": "rgba(245, 158, 11, 0.42)",
            "alert_warn_text": "#fde68a",
            "alert_err_bg": "rgba(159, 18, 57, 0.22)",
            "alert_err_border": "rgba(244, 63, 94, 0.45)",
            "alert_err_text": "#fecdd3",
            "alert_ok_bg": "rgba(6, 95, 70, 0.22)",
            "alert_ok_border": "rgba(16, 185, 129, 0.42)",
            "alert_ok_text": "#d1fae5",
            "flow_active_bg": "rgba(34, 211, 238, 0.14)",
            "flow_active_border": "rgba(34, 211, 238, 0.55)",
            "flow_warn_bg": "rgba(245, 158, 11, 0.13)",
            "flow_warn_border": "rgba(245, 158, 11, 0.55)",
            "flow_alert_bg": "rgba(244, 63, 94, 0.14)",
            "flow_alert_border": "rgba(244, 63, 94, 0.58)",
            "flow_ok_bg": "rgba(16, 185, 129, 0.12)",
            "flow_ok_border": "rgba(16, 185, 129, 0.52)",
            "chart_head_bg": "rgba(12, 20, 37, 0.72)",
            "mono_accent": "#38bdf8",
            "json_key": "#e2e8f0",
            "json_str": "#67e8f9",
            "json_num": "#6ee7b7",
            "json_bool": "#c4b5fd",
            "json_brace": "#94a3b8",
            "tooltip_bg": "#0f172a",
            "tooltip_text": "#f1f5f9",
            "tooltip_border": "rgba(56, 189, 248, 0.40)",
            "color_scheme": "dark",
        }

    css = f"""<style>
  :root {{
    color-scheme: {v['color_scheme']};
    --trace-text: {v['text']};
    --trace-text-sec: {v['text_sec']};
    --trace-text-mut: {v['text_mut']};
    --trace-surface: {v['surface']};
    --trace-surface-alt: {v['surface_alt']};
    --trace-surface-elev: {v['surface_elev']};
    --trace-border: {v['border']};
    --trace-border-hover: {v['border_hover']};
    --trace-mono-accent: {v['mono_accent']};
    --trace-excerpt-bg: {v['excerpt_bg']};
    --trace-excerpt-text: {v['excerpt_text']};
    --trace-card-shadow: {v['card_shadow']};
  }}
  html, body, [class*="css"] {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI Variable', 'Segoe UI', Inter, Roboto, sans-serif;
    color: {v['text']};
  }}
  *, *::before, *::after {{
    box-sizing: border-box;
  }}
  code, pre, .trace-mono {{
    font-family: 'Cascadia Code', 'JetBrains Mono', Consolas, 'Courier New', monospace !important;
  }}
  .stApp {{
    background: {v['app_bg']} !important;
    color: {v['text']} !important;
    overflow-x: clip !important;
  }}
  header[data-testid="stHeader"] {{
    background: {v['header_bg']} !important;
    border-bottom: 1px solid {v['header_border']} !important;
    backdrop-filter: blur(10px);
    height: 3.1rem !important;
  }}
  header[data-testid="stHeader"] svg,
  header[data-testid="stHeader"] button {{
    color: {v['toolbar_icon']} !important;
    fill: {v['toolbar_icon']} !important;
  }}
  section[data-testid="stSidebar"] {{
    background: {v['surface']} !important;
    border-right: 1px solid {v['border']} !important;
  }}
  .block-container {{
    max-width: 1420px !important;
    padding-top: 4.15rem !important;
    padding-bottom: 3rem !important;
    padding-left: 2.2rem !important;
    padding-right: 2.2rem !important;
    overflow-x: clip !important;
  }}
  @media (max-width: 820px) {{
    .block-container {{
      padding-left: 1rem !important;
      padding-right: 1rem !important;
    }}
  }}
  iframe {{
    border: none !important;
    background: transparent !important;
    max-width: 100% !important;
  }}
  /* Global typography colors for Light & Dark consistency */
  .stMarkdown, .stMarkdown p, .stMarkdown li, .stMarkdown span,
  .stMarkdown strong, .stMarkdown em,
  [data-testid="stText"], [data-testid="stText"] pre, .stText,
  label, [data-testid="stWidgetLabel"] p, [data-testid="stWidgetLabel"] label,
  [data-testid="stRadio"] label span, [data-testid="stRadio"] label p,
  [data-testid="stCheckbox"] label span, [data-testid="stCheckbox"] label p,
  [data-testid="stToggle"] label span, [data-testid="stToggle"] label p {{
    color: {v['text']} !important;
  }}
  [data-testid="stWidgetLabel"] p {{
    font-weight: 600 !important;
    font-size: 0.80rem !important;
    color: {v['text_sec']} !important;
  }}
  [data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p,
  [data-testid="stCaptionContainer"] strong, .stCaption {{
    color: {v['text_mut']} !important;
    font-size: 0.82rem !important;
    line-height: 1.45 !important;
  }}
  .stMarkdown code, [data-testid="stCaptionContainer"] code {{
    background: {v['excerpt_bg']} !important;
    color: {v['mono_accent']} !important;
    border: 1px solid {v['border']};
    padding: 0.08rem 0.34rem;
    border-radius: 5px;
  }}
  pre, [data-testid="stCode"] pre, [data-testid="stCode"] code {{
    background: {v['excerpt_bg']} !important;
    color: {v['excerpt_text']} !important;
    border: 1px solid {v['border']} !important;
    border-radius: 9px !important;
  }}
  [data-testid="stCode"] pre code {{
    border: none !important;
    background: transparent !important;
  }}
  [data-testid="stText"] pre {{
    background: transparent !important;
    border: none !important;
    padding: 0.1rem 0 !important;
    margin: 0 !important;
    color: {v['text_sec']} !important;
    white-space: pre-wrap !important;
    word-break: break-word !important;
  }}
  h1 {{
    font-weight: 800 !important;
    letter-spacing: 0.06em !important;
    font-size: 2.1rem !important;
    line-height: 1.28 !important;
    padding-top: 0.12rem !important;
    padding-bottom: 0.06rem !important;
    margin-top: 0 !important;
    margin-bottom: 0.15rem !important;
    background: {v['h1_grad']};
    -webkit-background-clip: text;
    background-clip: text;
    -webkit-text-fill-color: transparent;
    overflow: visible !important;
  }}
  h2 {{
    font-size: 1.32rem !important;
    font-weight: 700 !important;
    line-height: 1.35 !important;
    color: {v['text']} !important;
    letter-spacing: -0.01em !important;
    margin-top: 0.6rem !important;
  }}
  h3, h4, h5, h6 {{
    font-weight: 600 !important;
    color: {v['text']} !important;
    line-height: 1.35 !important;
  }}
  /* Align Appearance switcher cleanly to the top-right */
  div[data-testid="stHorizontalBlock"]:first-of-type [data-testid="column"]:last-child,
  div[data-testid="stHorizontalBlock"]:first-of-type [data-testid="stColumn"]:last-child {{
    display: flex !important;
    justify-content: flex-end !important;
    align-items: flex-start !important;
  }}
  /* Navigation tabs */
  .stTabs [data-baseweb="tab-list"] {{
    gap: 0.32rem;
    background: {v['tab_bg']};
    border: 1px solid {v['border']};
    border-radius: 11px;
    padding: 0.3rem;
    overflow-x: auto;
    max-width: 100%;
  }}
  .stTabs [data-testid="stTab"],
  .stTabs [data-baseweb="tab"] {{
    height: 2.4rem;
    padding: 0 0.88rem;
    border-radius: 8px;
    color: {v['tab_text']} !important;
    font-size: 0.84rem;
    font-weight: 500;
    border: 1px solid transparent;
    transition: all 150ms ease;
    white-space: nowrap;
    background: transparent;
  }}
  .stTabs [data-testid="stTab"] p,
  .stTabs [data-baseweb="tab"] p,
  .stTabs [data-baseweb="tab"] div {{
    color: {v['tab_text']} !important;
  }}
  .stTabs [data-testid="stTab"]:hover,
  .stTabs [data-baseweb="tab"]:hover {{
    color: {v['tab_active_text']} !important;
    background: {v['tab_hover_bg']};
  }}
  .stTabs [data-testid="stTab"]:hover p,
  .stTabs [data-baseweb="tab"]:hover p {{
    color: {v['tab_active_text']} !important;
  }}
  .stTabs [aria-selected="true"] {{
    color: {v['tab_active_text']} !important;
    background: {v['tab_active_bg']} !important;
    border: 1px solid {v['tab_active_border']} !important;
    box-shadow: {v['tab_shadow']};
  }}
  .stTabs [aria-selected="true"] p, .stTabs [aria-selected="true"] div {{
    color: {v['tab_active_text']} !important;
    font-weight: 600 !important;
  }}
  .stTabs [data-baseweb="tab-highlight"],
  .stTabs [data-baseweb="tab-border"] {{
    display: none !important;
  }}
  /* Buttons */
  .stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {{
    background: {v['btn_bg']} !important;
    border: 1px solid {v['btn_border']} !important;
    color: {v['btn_text']} !important;
    border-radius: 9px !important;
    font-weight: 600 !important;
    font-size: 0.85rem !important;
    padding: 0.5rem 1.15rem !important;
    transition: all 150ms ease !important;
    box-shadow: {v['btn_shadow']};
  }}
  .stButton > button p, .stDownloadButton > button p, .stFormSubmitButton > button p {{
    color: {v['btn_text']} !important;
  }}
  .stButton > button:hover:not(:disabled),
  .stDownloadButton > button:hover:not(:disabled),
  .stFormSubmitButton > button:hover:not(:disabled) {{
    filter: brightness(1.06);
    transform: translateY(-1px);
  }}
  .stButton > button:disabled,
  .stDownloadButton > button:disabled,
  .stFormSubmitButton > button:disabled {{
    background: {v['btn_disabled_bg']} !important;
    border-color: {v['btn_disabled_border']} !important;
    color: {v['btn_disabled_text']} !important;
    box-shadow: none !important;
    opacity: 0.85 !important;
    transform: none !important;
  }}
  .stButton > button:disabled p {{
    color: {v['btn_disabled_text']} !important;
  }}
  /* Form inputs, selectboxes & dropdown portals */
  [data-baseweb="select"] > div,
  [data-baseweb="input"] > div,
  input[type="text"],
  textarea {{
    background: {v['input_bg']} !important;
    color: {v['input_text']} !important;
    border-color: {v['input_border']} !important;
    border-radius: 8px !important;
  }}
  input::placeholder, textarea::placeholder {{
    color: {v['text_mut']} !important;
    opacity: 1 !important;
  }}
  [data-baseweb="select"] span,
  [data-baseweb="select"] div,
  [data-baseweb="select"] svg {{
    color: {v['input_text']} !important;
    fill: {v['input_text']} !important;
  }}
  [data-baseweb="popover"],
  [data-baseweb="popover"] > div,
  [data-baseweb="menu"],
  ul[role="listbox"] {{
    background: {v['surface']} !important;
    color: {v['text']} !important;
    border: 1px solid {v['border']} !important;
    border-radius: 9px !important;
    box-shadow: {v['card_shadow']} !important;
  }}
  ul[role="listbox"] li,
  [role="option"],
  [role="option"] * {{
    background: transparent !important;
    color: {v['text']} !important;
  }}
  ul[role="listbox"] li:hover,
  [role="option"]:hover,
  [role="option"][aria-selected="true"] {{
    background: {v['surface_elev']} !important;
    color: {v['text']} !important;
  }}
  /* Radio control pills */
  div[data-testid="stRadio"] > div[role="radiogroup"] {{
    background: {v['surface']} !important;
    border: 1px solid {v['border']} !important;
    border-radius: 10px !important;
    padding: 0.34rem 0.72rem !important;
    gap: 0.75rem !important;
    display: inline-flex !important;
    flex-wrap: wrap !important;
    box-shadow: {v['card_shadow']};
  }}
  div[data-testid="stRadio"] [role="radio"] {{
    accent-color: {v['radio_accent']} !important;
  }}
  div[data-testid="stRadio"] label {{
    margin-bottom: 0 !important;
  }}
  /* Toggle switch */
  [data-testid="stToggle"] [data-baseweb="checkbox"] > div:first-child {{
    background-color: {v['toggle_off_bg']} !important;
  }}
  [data-testid="stToggle"] input:checked + div {{
    background-color: {v['toggle_on_bg']} !important;
  }}
  /* Expanders */
  div[data-testid="stExpander"] {{
    background: {v['surface']} !important;
    border: 1px solid {v['border']} !important;
    border-radius: 11px !important;
    overflow: hidden;
    box-shadow: {v['card_shadow']};
  }}
  div[data-testid="stExpander"] summary,
  div[data-testid="stExpander"] summary p,
  div[data-testid="stExpander"] summary span {{
    font-size: 0.88rem !important;
    font-weight: 600 !important;
    color: {v['text']} !important;
  }}
  div[data-testid="stExpander"] summary svg {{
    fill: {v['text_sec']} !important;
    color: {v['text_sec']} !important;
  }}
  div[data-testid="stExpander"] details {{
    border: none !important;
  }}
  div[data-testid="stExpanderDetails"] {{
    background: {v['surface']} !important;
    border-top: 1px solid {v['border']} !important;
    padding: 0.85rem 1rem !important;
  }}
  /* ALERTS: Single flat outer border across SYNTHETIC, PROMETHEUS & REPLAY — zero nested frames */
  [data-testid="stAlert"],
  [data-testid="stNotification"] {{
    margin: 0.45rem 0 0.65rem 0 !important;
    border-radius: 10px !important;
    padding: 0.72rem 1rem !important;
    background: {v['alert_info_bg']} !important;
    border: 1px solid {v['alert_info_border']} !important;
    box-shadow: none !important;
    overflow: hidden !important;
  }}
  [data-testid="stAlert"]:has([data-testid="stAlertContentInfo"]),
  [data-testid="stNotification"]:has([data-testid="stAlertContentInfo"]) {{
    background: {v['alert_info_bg']} !important;
    border: 1px solid {v['alert_info_border']} !important;
    color: {v['alert_info_text']} !important;
  }}
  [data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]),
  [data-testid="stNotification"]:has([data-testid="stAlertContentWarning"]) {{
    background: {v['alert_warn_bg']} !important;
    border: 1px solid {v['alert_warn_border']} !important;
    color: {v['alert_warn_text']} !important;
  }}
  [data-testid="stAlert"]:has([data-testid="stAlertContentError"]),
  [data-testid="stNotification"]:has([data-testid="stAlertContentError"]) {{
    background: {v['alert_err_bg']} !important;
    border: 1px solid {v['alert_err_border']} !important;
    color: {v['alert_err_text']} !important;
  }}
  [data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]),
  [data-testid="stNotification"]:has([data-testid="stAlertContentSuccess"]) {{
    background: {v['alert_ok_bg']} !important;
    border: 1px solid {v['alert_ok_border']} !important;
    color: {v['alert_ok_text']} !important;
  }}
  /* Strip ALL inner notification/alert wrapper backgrounds, borders & double padding */
  [data-testid="stAlert"] div[data-baseweb="notification"],
  [data-testid="stAlert"] [data-testid="stAlertContainer"],
  [data-testid="stAlert"] [data-testid="stAlertContentInfo"],
  [data-testid="stAlert"] [data-testid="stAlertContentWarning"],
  [data-testid="stAlert"] [data-testid="stAlertContentError"],
  [data-testid="stAlert"] [data-testid="stAlertContentSuccess"],
  [data-testid="stNotification"] div[data-baseweb="notification"],
  [data-testid="stNotification"] [data-testid="stAlertContainer"],
  [data-testid="stNotification"] [data-testid="stAlertContentInfo"],
  [data-testid="stNotification"] [data-testid="stAlertContentWarning"],
  [data-testid="stNotification"] [data-testid="stAlertContentError"],
  [data-testid="stNotification"] [data-testid="stAlertContentSuccess"] {{
    background: transparent !important;
    background-color: transparent !important;
    border: none !important;
    outline: none !important;
    padding: 0 !important;
    margin: 0 !important;
    box-shadow: none !important;
  }}
  [data-testid="stAlert"] > div,
  [data-testid="stNotification"] > div {{
    background: transparent !important;
    background-color: transparent !important;
    border: none !important;
    padding: 0 !important;
    box-shadow: none !important;
  }}
  [data-testid="stAlertContentInfo"] p, [data-testid="stAlertContentInfo"] span,
  [data-testid="stAlertContentInfo"] strong, [data-testid="stAlertContentInfo"] a,
  [data-testid="stAlertContentInfo"] li, [data-testid="stAlertContentInfo"] svg {{
    color: {v['alert_info_text']} !important;
    fill: {v['alert_info_text']} !important;
  }}
  [data-testid="stAlertContentWarning"] p, [data-testid="stAlertContentWarning"] span,
  [data-testid="stAlertContentWarning"] strong, [data-testid="stAlertContentWarning"] a,
  [data-testid="stAlertContentWarning"] li, [data-testid="stAlertContentWarning"] svg {{
    color: {v['alert_warn_text']} !important;
    fill: {v['alert_warn_text']} !important;
  }}
  [data-testid="stAlertContentError"] p, [data-testid="stAlertContentError"] span,
  [data-testid="stAlertContentError"] strong, [data-testid="stAlertContentError"] a,
  [data-testid="stAlertContentError"] li, [data-testid="stAlertContentError"] svg {{
    color: {v['alert_err_text']} !important;
    fill: {v['alert_err_text']} !important;
  }}
  [data-testid="stAlertContentSuccess"] p, [data-testid="stAlertContentSuccess"] span,
  [data-testid="stAlertContentSuccess"] strong, [data-testid="stAlertContentSuccess"] a,
  [data-testid="stAlertContentSuccess"] li, [data-testid="stAlertContentSuccess"] svg {{
    color: {v['alert_ok_text']} !important;
    fill: {v['alert_ok_text']} !important;
  }}
  [data-testid="stAlert"] code,
  [data-testid="stNotification"] code {{
    background: rgba(15, 23, 42, 0.08) !important;
    border: none !important;
    color: inherit !important;
  }}
  /* Forms, Dataframes, JSON */
  [data-testid="stForm"] {{
    background: {v['surface']} !important;
    border: 1px solid {v['border']} !important;
    border-radius: 12px !important;
    padding: 1rem 1.15rem !important;
    box-shadow: {v['card_shadow']};
  }}
  div[data-testid="stDataFrame"] {{
    border: 1px solid {v['border']} !important;
    border-radius: 10px !important;
    overflow: hidden;
    background: {v['surface']} !important;
    box-shadow: {v['card_shadow']};
  }}
  [data-testid="stJson"] {{
    background: {v['surface']} !important;
    border: 1px solid {v['border']} !important;
    border-radius: 10px !important;
    padding: 0.85rem 1rem !important;
    color: {v['text']} !important;
    box-shadow: {v['card_shadow']};
  }}
  [data-testid="stJson"] .react-json-view {{
    background: transparent !important;
    color: {v['text']} !important;
  }}
  [data-testid="stJson"] .object-key,
  [data-testid="stJson"] .object-key span {{
    color: {v['json_key']} !important;
  }}
  [data-testid="stJson"] .variable-value span,
  [data-testid="stJson"] .string-value {{
    color: {v['json_str']} !important;
  }}
  [data-testid="stJson"] .node-ellipsis,
  [data-testid="stJson"] .brace-row span,
  [data-testid="stJson"] .object-meta-data span {{
    color: {v['json_brace']} !important;
  }}
  /* Altair / Vega-Lite tooltips & Streamlit tooltips */
  #vg-tooltip-element,
  [data-baseweb="tooltip"] > div {{
    background: {v['tooltip_bg']} !important;
    color: {v['tooltip_text']} !important;
    border: 1px solid {v['tooltip_border']} !important;
    border-radius: 8px !important;
    box-shadow: 0 6px 20px rgba(2, 6, 23, 0.25) !important;
  }}
  #vg-tooltip-element table td {{
    color: {v['tooltip_text']} !important;
  }}
  #vg-tooltip-element table td.key {{
    color: #94a3b8 !important;
  }}
  /* Custom glass/elevated cards */
  .trace-card {{
    background: {v['surface']};
    border: 1px solid {v['border']};
    border-radius: 13px;
    padding: 0.95rem 1.1rem;
    box-shadow: {v['card_shadow']};
    margin-bottom: 0.75rem;
    transition: border-color 160ms ease;
    color: {v['text']};
  }}
  .trace-card:hover {{
    border-color: {v['border_hover']};
  }}
  .trace-card-accent {{
    border-left: 3.5px solid var(--accent, {v['mono_accent']});
  }}
  .trace-kpi-label {{
    font-size: 0.70rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: {v['text_mut']};
    margin-bottom: 0.34rem;
  }}
  .trace-kpi-value {{
    font-size: 1.36rem;
    font-weight: 700;
    color: {v['text']};
    line-height: 1.18;
    font-variant-numeric: tabular-nums;
  }}
  .trace-kpi-sub {{
    font-size: 0.74rem;
    color: {v['text_sec']};
    margin-top: 0.32rem;
    line-height: 1.35;
  }}
  /* Chart card headers */
  .trace-chart-card {{
    background: {v['chart_head_bg']};
    border: 1px solid {v['border']};
    border-radius: 12px;
    padding: 0.72rem 0.92rem 0.55rem 0.92rem;
    margin-bottom: 0.35rem;
    box-shadow: {v['card_shadow']};
  }}
  .trace-chart-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
    margin-bottom: 0.15rem;
  }}
  .trace-chart-title {{
    font-size: 0.88rem;
    font-weight: 600;
    color: {v['text']};
  }}
  .trace-chart-sub {{
    font-size: 0.73rem;
    color: {v['text_mut']};
  }}
  /* Top status strip */
  .trace-banner {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 0.85rem;
    background: {v['banner_bg']};
    border: 1px solid {v['banner_border']};
    border-radius: 13px;
    padding: 0.75rem 1.05rem;
    margin: 0.25rem 0 0.85rem 0;
    box-shadow: {v['card_shadow']};
    color: {v['text']};
  }}
  .trace-badge {{
    display: inline-flex;
    align-items: center;
    gap: 0.38rem;
    padding: 0.22rem 0.62rem;
    border-radius: 999px;
    font-size: 0.71rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    border: 1px solid transparent;
    white-space: nowrap;
  }}
  .trace-dot {{
    width: 7px;
    height: 7px;
    border-radius: 50%;
    display: inline-block;
  }}
  /* Incident lifecycle flow */
  .trace-flow {{
    display: flex;
    flex-wrap: nowrap;
    align-items: center;
    gap: 0.35rem;
    padding: 0.8rem 0.95rem;
    background: {v['surface']};
    border: 1px solid {v['border']};
    border-radius: 12px;
    margin: 0.45rem 0 0.9rem 0;
    overflow-x: auto;
    box-shadow: {v['card_shadow']};
  }}
  .trace-flow-step {{
    flex: 1 1 0;
    min-width: 125px;
    padding: 0.55rem 0.7rem;
    border-radius: 9px;
    border: 1px solid {v['border']};
    background: {v['surface_alt']};
    text-align: center;
  }}
  .trace-flow-step.active {{
    border-color: {v['flow_active_border']};
    background: {v['flow_active_bg']};
  }}
  .trace-flow-step.warn {{
    border-color: {v['flow_warn_border']};
    background: {v['flow_warn_bg']};
  }}
  .trace-flow-step.alert {{
    border-color: {v['flow_alert_border']};
    background: {v['flow_alert_bg']};
  }}
  .trace-flow-step.ok {{
    border-color: {v['flow_ok_border']};
    background: {v['flow_ok_bg']};
  }}
  .trace-flow-title {{
    font-size: 0.67rem;
    font-weight: 700;
    letter-spacing: 0.07em;
    color: {v['text']};
  }}
  .trace-flow-state {{
    font-size: 0.72rem;
    color: {v['text_sec']};
    margin-top: 0.2rem;
    font-family: 'Cascadia Code', 'JetBrains Mono', monospace;
  }}
  .trace-flow-arrow {{
    color: {v['arrow']};
    font-size: 0.95rem;
    flex: 0 0 auto;
    padding: 0 0.12rem;
  }}
  /* Grids */
  .trace-grid-4 {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.75rem;
    margin-bottom: 0.75rem;
  }}
  .trace-grid-3 {{
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.75rem;
    margin-bottom: 0.75rem;
  }}
  .trace-grid-2 {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.75rem;
    margin-bottom: 0.75rem;
  }}
  @media (max-width: 1100px) {{
    .trace-grid-4 {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .trace-grid-3 {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  }}
  @media (max-width: 700px) {{
    .trace-grid-4, .trace-grid-3, .trace-grid-2 {{ grid-template-columns: 1fr; }}
  }}
  .trace-section-title {{
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: {v['section_title']};
    margin: 0.85rem 0 0.45rem 0;
  }}
  /* Timeline cards */
  .trace-timeline-item {{
    position: relative;
    padding: 0.75rem 0.95rem 0.75rem 1.25rem;
    border-left: 2.5px solid {v['mono_accent']};
    margin-left: 0.45rem;
    margin-bottom: 0.55rem;
    background: {v['surface']};
    border-top: 1px solid {v['border']};
    border-right: 1px solid {v['border']};
    border-bottom: 1px solid {v['border']};
    border-radius: 0 10px 10px 0;
    box-shadow: {v['card_shadow']};
  }}
  .trace-timeline-node {{
    position: absolute;
    left: -6.5px;
    top: 1.0rem;
    width: 11px;
    height: 11px;
    border-radius: 50%;
    border: 2px solid {v['surface']};
  }}
  /* Evidence cards */
  .trace-ev-card {{
    background: {v['surface']};
    border: 1px solid {v['border']};
    border-radius: 11px;
    padding: 0.85rem 1rem;
    margin-bottom: 0.6rem;
    box-shadow: {v['card_shadow']};
  }}
  .trace-ev-excerpt {{
    background: {v['excerpt_bg']};
    border: 1px solid {v['border']};
    border-radius: 7px;
    padding: 0.55rem 0.75rem;
    font-family: 'Cascadia Code', 'JetBrains Mono', monospace;
    font-size: 0.76rem;
    color: {v['excerpt_text']};
    white-space: pre-wrap;
    word-break: break-word;
    margin-top: 0.45rem;
  }}
  .trace-read-only-chip {{
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    padding: 0.2rem 0.58rem;
    border-radius: 999px;
    background: {v['ro_bg']};
    border: 1px solid {v['ro_border']};
    color: {v['ro_text']};
    font-size: 0.71rem;
    font-weight: 600;
    letter-spacing: 0.05em;
  }}
</style>"""
    return "\n".join(line for line in css.splitlines() if line.strip())


def badge_html(label: str, color: str | None = None, *, theme: str = "dark") -> str:
    accent = color or status_color(label, theme)
    alpha = "18" if normalize_theme(theme) == "light" else "22"
    border_alpha = "66" if normalize_theme(theme) == "light" else "58"
    return (
        f'<span class="trace-badge" style="color:{accent};'
        f'background:{accent}{alpha};border-color:{accent}{border_alpha};">'
        f'<span class="trace-dot" style="background:{accent};"></span>'
        f'{esc(label)}</span>'
    )


def severity_badge_html(level: str | None, *, theme: str = "dark") -> str:
    mode = normalize_theme(theme)
    normalized = (level or "UNASSESSED").upper()
    color = severity_color(normalized, mode)
    bg_map = SEVERITY_BG_LIGHT if mode == "light" else SEVERITY_BG_DARK
    bg = bg_map.get(normalized, "rgba(100,116,139,0.14)")
    return (
        f'<span class="trace-badge" style="color:{color};background:{bg};'
        f'border-color:{color}66;">'
        f'<span class="trace-dot" style="background:{color};"></span>'
        f'{esc(normalized)}</span>'
    )


def kpi_card_html(
    label: str,
    value: str,
    subtitle: str = "",
    *,
    accent: str | None = None,
) -> str:
    accent_style = f"--accent:{accent};" if accent else ""
    extra_cls = " trace-card-accent" if accent else ""
    sub_html = f'<div class="trace-kpi-sub">{esc(subtitle)}</div>' if subtitle else ""
    return (
        f'<div class="trace-card{extra_cls}" style="{accent_style}">'
        f'<div class="trace-kpi-label">{esc(label)}</div>'
        f'<div class="trace-kpi-value">{esc(value)}</div>'
        f'{sub_html}'
        f'</div>'
    )


def kpi_grid_html(cards: Iterable[str], columns: int = 4) -> str:
    cls = f"trace-grid-{columns}" if columns in (2, 3, 4) else "trace-grid-4"
    return f'<div class="{cls}">{"".join(cards)}</div>'


def chart_header_html(
    title: str,
    subtitle: str,
    *,
    status_label: str,
    status_hex: str,
    theme: str = "dark",
) -> str:
    return (
        '<div class="trace-chart-card">'
        '<div class="trace-chart-head">'
        f'<span class="trace-chart-title">{esc(title)}</span>'
        f'{badge_html(status_label, status_hex, theme=theme)}'
        '</div>'
        f'<div class="trace-chart-sub">{esc(subtitle)}</div>'
        '</div>'
    )


def status_banner_html(
    *,
    data_source: str,
    active_mode: str,
    connection_label: str,
    connection_color: str,
    last_collected: str,
    investigation_state: str,
    theme: str = "dark",
) -> str:
    palette = get_palette(theme)
    source_color = {
        "SYNTHETIC": palette["violet"],
        "PROMETHEUS": palette["cyan"],
        "REPLAY": palette["blue"],
    }.get(data_source, palette["slate"])
    return (
        '<div class="trace-banner">'
        '<div style="display:flex;flex-wrap:wrap;gap:0.48rem;align-items:center;">'
        '<span class="trace-read-only-chip">READ-ONLY · LEVEL 1</span>'
        f'{badge_html(f"Source: {data_source}", source_color, theme=theme)}'
        f'{badge_html(f"Mode: {active_mode}", palette["blue"] if active_mode != "INVALID" else palette["crimson"], theme=theme)}'
        f'{badge_html(connection_label, connection_color, theme=theme)}'
        '</div>'
        f'<div style="display:flex;flex-wrap:wrap;gap:0.75rem;align-items:center;font-size:0.76rem;color:{palette["text_muted"]};">'
        f'<span>Last collection: <span class="trace-mono" style="color:{palette["text_primary"]};">{esc(last_collected)}</span></span>'
        f'<span>Engine: <span class="trace-mono" style="color:{palette["cyan"]};font-weight:600;">{esc(investigation_state)}</span></span>'
        '</div>'
        '</div>'
    )


def incident_flow_html(
    *,
    detection_status: str | None,
    has_investigation: bool,
    step_count: int,
    evidence_count: int,
    root_cause_assessment: str | None,
) -> str:
    """Render the live 5-stage incident flow strictly from confirmed backend states."""
    if not has_investigation:
        stages = [
            ("NORMAL", "awaiting run", ""),
            ("ANOMALY DETECTED", "not evaluated", ""),
            ("INVESTIGATION", "idle", ""),
            ("EVIDENCE COLLECTED", "0 records", ""),
            ("ROOT CAUSE ASSESSED", "pending", ""),
        ]
    else:
        det = (detection_status or "unknown").casefold()
        if det == "normal":
            s1 = ("NORMAL", "confirmed normal", "ok")
            s2 = ("ANOMALY DETECTED", "none detected", "")
        elif det == "confirmed_incident":
            s1 = ("NORMAL", "baseline exited", "")
            s2 = ("ANOMALY DETECTED", "confirmed_incident", "alert")
        elif det in {"potential_incident", "anomaly"}:
            s1 = ("NORMAL", "deviation seen", "")
            s2 = ("ANOMALY DETECTED", det, "warn")
        else:
            s1 = ("NORMAL", "unconfirmed", "")
            s2 = ("ANOMALY DETECTED", det, "active")

        s3 = ("INVESTIGATION", f"{step_count} tool step(s)", "active" if step_count > 0 else "")
        s4 = (
            "EVIDENCE COLLECTED",
            f"{evidence_count} record(s)",
            "ok" if evidence_count > 0 else "warn",
        )
        rca = (root_cause_assessment or "inconclusive").casefold()
        if det == "normal":
            s5 = ("ROOT CAUSE ASSESSED", "no issue indicated", "ok")
        elif rca == "probable":
            s5 = ("ROOT CAUSE ASSESSED", "probable (unproven)", "alert")
        elif rca == "possible":
            s5 = ("ROOT CAUSE ASSESSED", "possible (limited)", "warn")
        else:
            s5 = ("ROOT CAUSE ASSESSED", rca, "active")
        stages = [s1, s2, s3, s4, s5]

    pieces: list[str] = ['<div class="trace-flow">']
    for idx, (title, state, cls) in enumerate(stages):
        if idx > 0:
            pieces.append('<div class="trace-flow-arrow">&#8594;</div>')
        extra = f" {cls}" if cls else ""
        pieces.append(
            f'<div class="trace-flow-step{extra}">'
            f'<div class="trace-flow-title">{esc(title)}</div>'
            f'<div class="trace-flow-state">{esc(state)}</div>'
            f'</div>'
        )
    pieces.append("</div>")
    return "".join(pieces)


def live_error_highlight_html(
    *,
    component: str,
    health_state: str,
    severity_level: str,
    signal_summary: str,
    metric_detail: str,
    observed_timestamp: str,
    evidence_ids: Iterable[str],
    investigation_status: str,
    theme: str = "dark",
) -> str:
    """Highlight an actual backend-detected error or component state honestly."""
    palette = get_palette(theme)
    state_norm = health_state.strip().upper()
    state_hex = (
        palette["crimson"]
        if state_norm == "FAILING"
        else palette["amber"]
        if state_norm == "DEGRADED"
        else palette["emerald"]
        if state_norm == "HEALTHY"
        else palette["slate"]
    )
    ev_list = [esc(item) for item in evidence_ids]
    ev_text = ", ".join(ev_list[:6]) if ev_list else "None returned"
    if len(ev_list) > 6:
        ev_text += f" (+{len(ev_list) - 6} more)"
    return (
        f'<div class="trace-card trace-card-accent" style="--accent:{state_hex};">'
        '<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.48rem;">'
        '<div style="display:flex;flex-wrap:wrap;gap:0.42rem;align-items:center;">'
        f'{badge_html(f"State: {state_norm}", state_hex, theme=theme)}'
        f'{severity_badge_html(severity_level, theme=theme)}'
        f'{badge_html(f"Investigation: {investigation_status}", palette["blue"], theme=theme)}'
        '</div>'
        f'<span class="trace-mono" style="font-size:0.74rem;color:{palette["text_muted"]};">'
        f'Observed: <strong style="color:{palette["text_primary"]};">{esc(observed_timestamp)}</strong>'
        '</span>'
        '</div>'
        f'<div style="font-size:0.93rem;font-weight:600;color:{palette["text_primary"]};line-height:1.42;margin-bottom:0.35rem;">'
        f'Component: <span class="trace-mono" style="color:{state_hex};">{esc(component)}</span> — {esc(signal_summary)}'
        '</div>'
        f'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:0.5rem;font-size:0.76rem;color:{palette["text_secondary"]};">'
        f'<div><strong style="color:{palette["text_muted"]};">Metric / Signal:</strong> {esc(metric_detail)}</div>'
        f'<div><strong style="color:{palette["text_muted"]};">Evidence IDs:</strong> <span class="trace-mono">{ev_text}</span></div>'
        '</div>'
        '</div>'
    )


def requirement_chip_list_html(
    items: Iterable[tuple[str, str, bool]],
    *,
    theme: str = "dark",
) -> str:
    """Render a compact matrix for the supplied capability inventory."""
    palette = get_palette(theme)
    chips = []
    for label, detail, ok in items:
        color = palette["emerald"] if ok else palette["amber"]
        chips.append(
            f'<div style="padding:0.48rem 0.68rem;border-radius:8px;'
            f'background:{palette["bg_panel"]};border:1px solid {color}55;'
            f'box-shadow:var(--trace-card-shadow);">'
            f'<div style="font-size:0.74rem;font-weight:600;color:{palette["text_primary"]};'
            f'display:flex;align-items:center;gap:0.35rem;">'
            f'<span style="color:{color};">&#9679;</span>{esc(label)}</div>'
            f'<div style="font-size:0.69rem;color:{palette["text_secondary"]};margin-top:0.15rem;">{esc(detail)}</div>'
            f'</div>'
        )
    return (
        '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(215px,1fr));'
        'gap:0.48rem;margin-top:0.35rem;">'
        + "".join(chips)
        + "</div>"
    )
