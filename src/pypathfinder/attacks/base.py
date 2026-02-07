"""
Base attack class for pyPathfinder.

Provides common functionality for all attack types.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional
import threading
import time

from rich.console import Console

console = Console()


@dataclass
class AttackStats:
    """Statistics for attack execution."""
    packets_sent: int = 0
    packets_received: int = 0
    start_time: Optional[datetime] = None
    stop_time: Optional[datetime] = None
    errors: list[str] = field(default_factory=list)
    
    @property
    def duration(self) -> float:
        """Get attack duration in seconds."""
        if not self.start_time:
            return 0.0
        end = self.stop_time or datetime.now()
        return (end - self.start_time).total_seconds()
    
    @property
    def packets_per_second(self) -> float:
        """Get average packets sent per second."""
        if self.duration <= 0:
            return 0.0
        return self.packets_sent / self.duration


class BaseAttack(ABC):
    """
    Base class for all attack types.
    
    Provides common lifecycle management, statistics tracking,
    and callback registration.
    """
    
    name: str = "Base Attack"
    description: str = "Base attack class"
    
    def __init__(self, interface: str):
        """
        Initialize the attack.
        
        Args:
            interface: Network interface to use
        """
        self.interface = interface
        self.running = False
        self.stats = AttackStats()
        self._thread: Optional[threading.Thread] = None
        self._callbacks: list[Callable] = []
        self._stop_event = threading.Event()
    
    def register_callback(self, callback: Callable):
        """
        Register a callback for attack events.
        
        Callback receives: (event_type: str, data: dict)
        """
        self._callbacks.append(callback)
    
    def _notify(self, event_type: str, data: dict = None):
        """Notify all registered callbacks."""
        for callback in self._callbacks:
            try:
                callback(event_type, data or {})
            except Exception as e:
                self.stats.errors.append(f"Callback error: {e}")
    
    def start(self):
        """Start the attack."""
        if self.running:
            console.print("[yellow]Attack already running[/yellow]")
            return
        
        self.running = True
        self.stats = AttackStats(start_time=datetime.now())
        self._stop_event.clear()
        
        self._notify("started", {"name": self.name})
        console.print(f"[bold green]Starting {self.name}...[/bold green]")
        
        try:
            self._setup()
            self._run()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
    
    def start_async(self):
        """Start the attack in a background thread."""
        if self.running:
            console.print("[yellow]Attack already running[/yellow]")
            return
        
        self._thread = threading.Thread(target=self.start, daemon=True)
        self._thread.start()
    
    def stop(self):
        """Stop the attack and cleanup."""
        if not self.running:
            return
        
        self.running = False
        self._stop_event.set()
        self.stats.stop_time = datetime.now()
        
        console.print(f"[yellow]Stopping {self.name}...[/yellow]")
        
        try:
            self._cleanup()
        except Exception as e:
            self.stats.errors.append(f"Cleanup error: {e}")
            console.print(f"[red]Cleanup error: {e}[/red]")
        
        self._notify("stopped", {
            "packets_sent": self.stats.packets_sent,
            "duration": self.stats.duration
        })
        
        console.print(f"[green]{self.name} stopped.[/green]")
        console.print(f"[dim]Packets sent: {self.stats.packets_sent} | "
                     f"Duration: {self.stats.duration:.1f}s[/dim]")
    
    def wait(self, timeout: float = None):
        """Wait for the attack to complete."""
        if self._thread:
            self._thread.join(timeout)
    
    @abstractmethod
    def _setup(self):
        """
        Setup before attack starts.
        
        Override to perform setup like enabling IP forwarding,
        resolving MAC addresses, etc.
        """
        pass
    
    @abstractmethod
    def _run(self):
        """
        Main attack loop.
        
        Override to implement the attack logic. Should check
        self.running and self._stop_event periodically.
        """
        pass
    
    @abstractmethod
    def _cleanup(self):
        """
        Cleanup after attack stops.
        
        Override to restore network state, disable IP forwarding, etc.
        """
        pass
