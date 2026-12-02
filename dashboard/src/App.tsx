import { Routes, Route } from "react-router-dom";
import IdeShell from "./components/IdeShell";
import DashboardPage from "./pages/DashboardPage";
import SessionsPage from "./pages/SessionsPage";
import AuditPage from "./pages/AuditPage";
import ThreatsPage from "./pages/ThreatsPage";
import PosturePage from "./pages/PosturePage";
import ScansPage from "./pages/ScansPage";
import IntegrationsPage from "./pages/IntegrationsPage";
import AgentsPage from "./pages/AgentsPage";
import AttackPathsPage from "./pages/AttackPathsPage";
import AssetsPage from "./pages/AssetsPage";
import CompliancePage from "./pages/CompliancePage";
import AlertsPage from "./pages/AlertsPage";
import Soc2Page from "./pages/Soc2Page";
import RbacPage from "./pages/RbacPage";
import FrameworksPage from "./pages/FrameworksPage";
import CryptoPoliciesPage from "./pages/CryptoPoliciesPage";
import OverlayPage from "./pages/OverlayPage";
import EstatePage from "./pages/EstatePage";
import EndpointsPage from "./pages/EndpointsPage";
import CertificatesPage from "./pages/CertificatesPage";
import RemediationsPage from "./pages/RemediationsPage";
import SettingsPage from "./pages/SettingsPage";
import HardwarePage from "./pages/HardwarePage";
import MigrationPage from "./pages/MigrationPage";
import InterfacesPage from "./pages/InterfacesPage";
import AiInventoryPage from "./pages/AiInventoryPage";

export default function App() {
  return (
    <IdeShell>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/posture" element={<PosturePage />} />
        <Route path="/agents" element={<AgentsPage />} />
        <Route path="/attack-paths" element={<AttackPathsPage />} />
        <Route path="/attack-paths/graph" element={<AttackPathsPage />} />
        <Route path="/remediations" element={<RemediationsPage />} />
        <Route path="/assets" element={<AssetsPage />} />
        <Route path="/scans" element={<ScansPage />} />
        <Route path="/compliance" element={<CompliancePage />} />
        <Route path="/soc2" element={<Soc2Page />} />
        <Route path="/frameworks" element={<FrameworksPage />} />
        <Route path="/crypto-policies" element={<CryptoPoliciesPage />} />
        <Route path="/overlay" element={<OverlayPage />} />
        <Route path="/estate" element={<EstatePage />} />
        <Route path="/estate/map" element={<EstatePage />} />
        <Route path="/endpoints" element={<EndpointsPage />} />
        <Route path="/hardware" element={<HardwarePage />} />
        <Route path="/certificates" element={<CertificatesPage />} />
        <Route path="/rbac" element={<RbacPage />} />
        <Route path="/sessions" element={<SessionsPage />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route path="/threats" element={<ThreatsPage />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/integrations" element={<IntegrationsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/migration" element={<MigrationPage />} />
        <Route path="/interfaces" element={<InterfacesPage />} />
        <Route path="/ai" element={<AiInventoryPage />} />
      </Routes>
    </IdeShell>
  );
}
