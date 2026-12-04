"""Dark & Light Qt stylesheets for NetVision."""

CYBER_DARK_QSS = """
QMainWindow, QWidget {
    background-color: #111827;
    color: #e5e7eb;
    font-family: "Segoe UI", Arial, sans-serif;
    font-size: 13px;
}
QGroupBox {
    border: 1px solid #1f2937;
    border-radius: 8px;
    margin-top: 12px;
    padding: 12px 10px 10px 10px;
    background-color: #161f30;
    font-weight: 600;
    color: #38bdf8;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}
QLineEdit, QComboBox, QTextEdit, QPlainTextEdit, QListWidget, QTableWidget {
    background-color: #0b1220;
    color: #f3f4f6;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 6px 8px;
    selection-background-color: #0284c7;
    selection-color: #ffffff;
}
QLineEdit:focus, QComboBox:focus {
    border: 1px solid #38bdf8;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox QAbstractItemView {
    background-color: #0f172a;
    color: #f8fafc;
    border: 1px solid #38bdf8;
    selection-background-color: #0284c7;
    selection-color: #ffffff;
}
QPushButton {
    background-color: #1e293b;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 8px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #334155;
}
QPushButton:disabled,
QPushButton#primaryBtn:disabled,
QPushButton#dangerBtn:disabled,
QPushButton#successBtn:disabled {
    background-color: #111827;
    color: #64748b;
    border-color: #1e293b;
}
QPushButton#primaryBtn {
    background-color: #0284c7;
    border-color: #0369a1;
    color: #ffffff;
}
QPushButton#primaryBtn:hover {
    background-color: #0369a1;
}
QPushButton#dangerBtn {
    background-color: #dc2626;
    border-color: #b91c1c;
    color: #ffffff;
}
QPushButton#dangerBtn:hover {
    background-color: #b91c1c;
}
QPushButton#successBtn {
    background-color: #16a34a;
    border-color: #15803d;
    color: #ffffff;
}
QPushButton#successBtn:hover {
    background-color: #15803d;
}
QTabWidget::pane {
    border: 1px solid #334155;
    border-radius: 6px;
    background-color: #0b1220;
}
QTabBar::tab {
    background-color: #1e293b;
    color: #94a3b8;
    padding: 8px 16px;
    margin-right: 3px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
}
QTabBar::tab:selected {
    background-color: #0284c7;
    color: #ffffff;
    font-weight: 600;
}
QHeaderView::section {
    background-color: #1e293b;
    color: #38bdf8;
    padding: 6px;
    border: 1px solid #334155;
    font-weight: 600;
}
QProgressBar {
    background-color: #1e293b;
    border: 1px solid #334155;
    border-radius: 6px;
    text-align: center;
    color: #f8fafc;
    height: 20px;
}
QProgressBar::chunk {
    background-color: #0ea5e9;
    border-radius: 5px;
}
QMenuBar {
    background-color: #0f172a;
    color: #e2e8f0;
    border-bottom: 1px solid #1e293b;
}
QMenuBar::item:selected {
    background-color: #1e293b;
}
QMenu {
    background-color: #0f172a;
    color: #e2e8f0;
    border: 1px solid #334155;
}
QMenu::item:selected {
    background-color: #0284c7;
}
QDockWidget {
    color: #e5e7eb;
    titlebar-close-icon: none;
}
QDockWidget::title {
    background-color: #1e293b;
    padding: 6px;
    font-weight: 600;
}
QStatusBar {
    background-color: #0f172a;
    color: #cbd5e1;
    border-top: 1px solid #1e293b;
}
QLabel#kpiCard {
    background-color: #1e293b;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 8px 12px;
    color: #e2e8f0;
}
"""

CLEAN_LIGHT_QSS = """
QMainWindow, QWidget {
    background-color: #f8fafc;
    color: #0f172a;
    font-family: "Segoe UI", Arial, sans-serif;
    font-size: 13px;
}
QGroupBox {
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    margin-top: 12px;
    padding: 12px 10px 10px 10px;
    background-color: #ffffff;
    font-weight: 600;
    color: #0369a1;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
}
QLineEdit, QComboBox, QTextEdit, QPlainTextEdit, QListWidget, QTableWidget {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 6px 8px;
    selection-background-color: #0284c7;
    selection-color: #ffffff;
}
QComboBox QAbstractItemView {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #0284c7;
    selection-background-color: #0284c7;
    selection-color: #ffffff;
}
QPushButton {
    background-color: #e2e8f0;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 8px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #cbd5e1;
}
QPushButton:disabled,
QPushButton#primaryBtn:disabled,
QPushButton#dangerBtn:disabled,
QPushButton#successBtn:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
    border-color: #cbd5e1;
}
QPushButton#primaryBtn {
    background-color: #0284c7;
    border-color: #0369a1;
    color: #ffffff;
}
QPushButton#primaryBtn:hover {
    background-color: #0369a1;
}
QPushButton#dangerBtn {
    background-color: #dc2626;
    border-color: #b91c1c;
    color: #ffffff;
}
QPushButton#successBtn {
    background-color: #16a34a;
    border-color: #15803d;
    color: #ffffff;
}
QTabWidget::pane {
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    background-color: #ffffff;
}
QTabBar::tab {
    background-color: #e2e8f0;
    color: #475569;
    padding: 8px 16px;
    margin-right: 3px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
}
QTabBar::tab:selected {
    background-color: #0284c7;
    color: #ffffff;
    font-weight: 600;
}
QHeaderView::section {
    background-color: #f1f5f9;
    color: #0369a1;
    padding: 6px;
    border: 1px solid #cbd5e1;
    font-weight: 600;
}
QProgressBar {
    background-color: #e2e8f0;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    text-align: center;
    color: #0f172a;
    height: 20px;
}
QProgressBar::chunk {
    background-color: #0284c7;
    border-radius: 5px;
}
QLabel#kpiCard {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 8px 12px;
    color: #0f172a;
}
"""
