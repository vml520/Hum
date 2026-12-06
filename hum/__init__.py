"""Hum: identity and trust for headless networks, built only from vetted cryptography.

    from hum import Target, Device, serve, enroll, connect
    from hum import Tunnel, serve_tunnels          # carry TCP protocols (MQTT, HTTP ...) over Hum

See README.md for an overview, SPEC.md for the protocol, SECURITY.md for the threat model.
"""
__version__ = "0.3.0"

from . import merkle
from .anchors import SoftwareAnchor, TpmAnchor
from .net import Channel, connect, enroll, serve, serve_channels
from .source import Device, DeviceBusy, Rejected, ResumeDeclined
from .target import Policy, Target
from .tpm import TpmError
from .tunnel import Tunnel, serve_tunnels
from .wire import ProtocolError

__all__ = ["Target", "Policy", "Device", "DeviceBusy", "Rejected", "ResumeDeclined", "SoftwareAnchor", "TpmAnchor",
           "TpmError", "serve", "serve_channels", "enroll", "connect", "Channel", "Tunnel", "serve_tunnels", "merkle",
           "ProtocolError", "__version__"]
