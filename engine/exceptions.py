import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""Custom domain exceptions for the NetDoctor analysis engine.

Owner: Shared (Haseeb, Wahid, Talha)
"""


class NetDoctorError(Exception):
    """Base exception for all NetDoctor errors."""


class PcapParseError(NetDoctorError):
    """Raised when a PCAP file cannot be read or parsed."""


class PcapNotFoundError(PcapParseError, FileNotFoundError):
    """Raised when the specified PCAP file does not exist."""


class PcapFormatError(PcapParseError):
    """Raised when a capture path has an invalid extension or unreadable format."""


class EmptyCaptureError(NetDoctorError):
    """Raised when a capture file yields zero valid parsed packets."""


class AnalysisCancelled(NetDoctorError, InterruptedError):
    """Raised when an analysis pipeline run is cancelled via cancel_event."""


class FeatureExtractionError(NetDoctorError):
    """Raised when metric features cannot be computed or transformed."""


class ModelNotTrainedError(NetDoctorError):
    """Raised when inference is attempted on an uninitialized model."""


class ModelLoadError(NetDoctorError):
    """Raised when loading a serialized model fails due to schema or format mismatch."""


class SecurityAnalysisError(NetDoctorError):
    """Raised when security rule evaluation fails."""


class AclGenerationError(NetDoctorError):
    """Raised when an ACL recommendation cannot be synthesized."""


class ReportExportError(NetDoctorError):
    """Raised when exporting an HTML analysis report fails."""
