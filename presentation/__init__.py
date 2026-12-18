import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""NetDoctor desktop presentation layer package.

Owner: Talha
"""

from presentation.app import NetDoctorApp

__all__ = ["NetDoctorApp"]
