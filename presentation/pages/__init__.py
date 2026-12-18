import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
"""NetDoctor presentation pages package.

Owner: Shared (Talha, Wahid)
"""

from presentation.pages.acl_page import AclPage
from presentation.pages.anomalies_page import AnomaliesPage
from presentation.pages.base_page import BasePage
from presentation.pages.connections_page import ConnectionsPage
from presentation.pages.dashboard_page import DashboardPage
from presentation.pages.reports_page import ReportsPage
from presentation.pages.security_page import SecurityPage
from presentation.pages.welcome_page import WelcomePage

__all__ = [
    "AclPage",
    "AnomaliesPage",
    "BasePage",
    "ConnectionsPage",
    "DashboardPage",
    "ReportsPage",
    "SecurityPage",
    "WelcomePage",
]
