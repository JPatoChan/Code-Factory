import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { NAV_ITEMS } from "../nav";
import { Logo } from "./Logo";

export function AppShell() {
  const [open, setOpen] = useState(false);
  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
        <div className="brand">
          <Logo />
          <div>
            <div className="brand-name">CodeFactory</div>
            <div className="brand-tag">Detect. Remediate. Validate.</div>
          </div>
          <button
            className="nav-toggle"
            aria-expanded={open}
            aria-controls="primary-nav"
            onClick={() => setOpen((o) => !o)}
          >
            {open ? "Close" : "Menu"}
          </button>
        </div>
        <nav id="primary-nav" aria-label="Primary" className="nav">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === "/"}
              onClick={() => setOpen(false)}
              className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`.trim()}
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-footer">by Pako Analytics</div>
      </aside>
      <main id="main" className="main" tabIndex={-1}>
        <Outlet />
      </main>
    </div>
  );
}
