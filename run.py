"""Entry point for Krat."""
import customtkinter as ctk

from krat import config
from krat.ui import AntivirusApp


def main():
    ctk.set_appearance_mode(config.THEME_MODE)
    ctk.set_default_color_theme("blue")
    app = AntivirusApp()
    app.mainloop()


if __name__ == "__main__":
    main()