import { createHashRouter, Navigate, useParams } from "react-router-dom";
import { lazy, Suspense, type ReactNode } from "react";
import RouteError from "@/pages/RouteError";
import { LoadingPage } from "@/components/loading";

// Eager: error boundary + loading fallback. Root shell and every page route
// are lazy-split so /login and the first paint stay light.
const Root = lazy(() => import("@/pages/Root"));
const Home = lazy(() => import("@/pages/Home"));
const Stats = lazy(() => import("@/pages/Stats"));
const Sites = lazy(() => import("@/pages/Sites"));
const Basic = lazy(() => import("@/pages/Basic"));
const Servers = lazy(() => import("@/pages/Servers"));
const Streams = lazy(() => import("@/pages/Streams"));
const Locations = lazy(() => import("@/pages/Locations"));
const Upstreams = lazy(() => import("@/pages/Upstreams"));
const Plugins = lazy(() => import("@/pages/Plugins"));
const Certificates = lazy(() => import("@/pages/Certificates"));
const Config = lazy(() => import("@/pages/Config"));
const Diagnostics = lazy(() => import("@/pages/Diagnostics"));
const Cache = lazy(() => import("@/pages/Cache"));
const Storages = lazy(() => import("@/pages/Storages"));
const Login = lazy(() => import("@/pages/Login"));
const NotFound = lazy(() => import("@/pages/NotFound"));

import {
  BASIC,
  CACHE,
  CERTIFICATES,
  CONFIG,
  DIAGNOSTICS,
  HOME,
  LOCATIONS,
  LOGIN,
  PLUGINS,
  SERVERS,
  SITES,
  STATS,
  STORAGES,
  STREAMS,
  UPSTREAMS,
} from "./route-paths.ts";

export {
  BASIC,
  CACHE,
  CERTIFICATES,
  CONFIG,
  DIAGNOSTICS,
  HOME,
  LOCATIONS,
  LOGIN,
  PLUGINS,
  SERVERS,
  SITES,
  STATS,
  STORAGES,
  STREAMS,
  UPSTREAMS,
};

function suspense(element: ReactNode, key: string) {
  return (
    <Suspense key={key} fallback={<LoadingPage />}>
      {element}
    </Suspense>
  );
}

/**
 * Accepts legacy/path-style entity URLs (`/locations/baidu`) and rewrites them
 * to the canonical query form (`/locations?name=baidu`) the edit pages read.
 */
function RedirectNamedEntity({ base }: { base: string }) {
  const { name } = useParams();
  const target = name ? `${base}?name=${encodeURIComponent(name)}` : base;
  return <Navigate to={target} replace />;
}

const entityBases = [
  SITES,
  SERVERS,
  STREAMS,
  LOCATIONS,
  UPSTREAMS,
  PLUGINS,
  CERTIFICATES,
  STORAGES,
] as const;

// Everything inside the app shell. Login is deliberately not here.
const pages = [
  { path: HOME, element: suspense(<Home />, HOME) },
  { path: STATS, element: suspense(<Stats />, STATS) },
  { path: SITES, element: suspense(<Sites />, SITES) },
  { path: BASIC, element: suspense(<Basic />, BASIC) },
  { path: SERVERS, element: suspense(<Servers />, SERVERS) },
  { path: STREAMS, element: suspense(<Streams />, STREAMS) },
  { path: LOCATIONS, element: suspense(<Locations />, LOCATIONS) },
  { path: UPSTREAMS, element: suspense(<Upstreams />, UPSTREAMS) },
  { path: PLUGINS, element: suspense(<Plugins />, PLUGINS) },
  { path: CERTIFICATES, element: suspense(<Certificates />, CERTIFICATES) },
  { path: CONFIG, element: suspense(<Config />, CONFIG) },
  { path: CACHE, element: suspense(<Cache />, CACHE) },
  { path: DIAGNOSTICS, element: suspense(<Diagnostics />, DIAGNOSTICS) },
  { path: STORAGES, element: suspense(<Storages />, STORAGES) },
  // Path-style aliases so pasted `/locations/foo` links still open the form.
  ...entityBases.map((base) => ({
    path: `${base}/:name`,
    element: <RedirectNamedEntity base={base} />,
  })),
  // In-shell 404 — keeps sidebar/header; must stay last among children.
  { path: "*", element: suspense(<NotFound />, "*") },
];

const router = createHashRouter([
  {
    element: suspense(<Root />, "root"),
    // Catches a throw from Root itself, where the shell cannot be kept.
    errorElement: <RouteError />,
    // Per page as well, so a crash in one route renders inside the layout and
    // leaves the sidebar and header usable instead of blanking the app.
    children: pages.map((page) => ({ ...page, errorElement: <RouteError /> })),
  },
  {
    // Outside the shell on purpose: the sidebar lists every config section and
    // the top bar polls the process, neither of which a visitor who has not
    // signed in should see or trigger. The layout route above is pathless, so
    // it only matches when one of its children does — /login falls through here.
    path: LOGIN,
    element: suspense(<Login />, LOGIN),
    errorElement: <RouteError />,
  },
]);

export default router;

export function goToHome() {
  router.navigate(HOME);
}

export function goToConfig() {
  router.navigate(CONFIG);
}

export function goToLogin() {
  router.navigate(LOGIN);
}
