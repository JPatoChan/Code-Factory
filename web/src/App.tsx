import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/AppShell";
import { NAV_ITEMS } from "./nav";
import { OverviewPage } from "./pages/OverviewPage";
import { RepositoriesPage } from "./pages/RepositoriesPage";
import { FindingsPage } from "./pages/FindingsPage";
import { RemediationPage } from "./pages/RemediationPage";
import { PlaceholderPage } from "./pages/PlaceholderPage";

export function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<OverviewPage />} />
        <Route path="/repositories" element={<RepositoriesPage />} />
        {NAV_ITEMS.filter((i) => i.path !== "/" && i.path !== "/repositories").map((i) => (
          <Route key={i.path} path={i.path} element={i.path.includes("findings") ? <FindingsPage /> : i.path === "/jobs" ? <RemediationPage /> : <PlaceholderPage path={i.path} />} />
        ))}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
