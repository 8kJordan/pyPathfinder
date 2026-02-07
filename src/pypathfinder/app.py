"""
pyPathfinder TUI Application.

Modern terminal user interface for MITM attacks using Textual.
"""

from pathlib import Path
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import (
    Button, DataTable, Footer, Header, Input, 
    Label, ListItem, ListView, OptionList, 
    RichLog, Rule, Select, Static, TabbedContent, TabPane
)
from textual.screen import Screen

from pypathfinder import __version__
from pypathfinder.ui.screens.main_menu import MainMenuScreen
from pypathfinder.ui.screens.target_discovery import TargetDiscoveryScreen
from pypathfinder.ui.screens.attack_control import AttackControlScreen


class PyPathfinderApp(App):
    """
    pyPathfinder Terminal User Interface.
    
    A modern, beautiful TUI for performing MITM attacks.
    """
    
    TITLE = "pyPathfinder"
    SUB_TITLE = f"MITM Attack Tool v{__version__}"
    CSS_PATH = Path(__file__).parent / "ui" / "styles.tcss"
    
    BINDINGS = [
        Binding("q", "quit", "Quit", show=True),
        Binding("escape", "back", "Back", show=True),
        Binding("?", "help", "Help", show=True),
        Binding("d", "toggle_dark", "Toggle Dark Mode", show=False),
    ]
    
    SCREENS = {
        "main_menu": MainMenuScreen,
        "target_discovery": TargetDiscoveryScreen,
        "attack_control": AttackControlScreen,
    }
    
    def __init__(self):
        super().__init__()
        self.selected_attack = None
        self.selected_interface = None
        self.selected_targets = []
    
    def on_mount(self) -> None:
        """Called when app is mounted."""
        self.push_screen("main_menu")
    
    def action_back(self) -> None:
        """Go back to previous screen."""
        if len(self.screen_stack) > 1:
            self.pop_screen()
    
    def action_help(self) -> None:
        """Show help screen."""
        self.notify(
            "Keyboard Shortcuts:\n"
            "↑/↓ - Navigate\n"
            "Enter - Select\n"
            "Esc - Back\n"
            "q - Quit",
            title="Help",
            timeout=5
        )
    
    def action_toggle_dark(self) -> None:
        """Toggle dark mode."""
        self.dark = not self.dark


def main():
    """Run the TUI application."""
    app = PyPathfinderApp()
    app.run()


if __name__ == "__main__":
    main()
