import test from "node:test";
import assert from "node:assert/strict";
import {
  deriveContainerExposePlan,
  deriveContainerUpstream,
  formatDockerPorts,
  isContainerExposed,
  sanitizeContainerSiteName,
  type LocalDockerContainer,
} from "./docker.ts";

function makeContainer(
  overrides: Partial<LocalDockerContainer> = {},
): LocalDockerContainer {
  return {
    id: "abcdef012345",
    name: "web-app",
    image: "nginx:1.27",
    state: "running",
    status: "Up 2 hours",
    ports: [
      {
        ip: "0.0.0.0",
        private_port: 80,
        public_port: 8080,
        type: "tcp",
      },
    ],
    network_ips: ["172.17.0.2"],
    labels: {
      "pingap.host": "app.example.com",
    },
    suggested_upstream: "127.0.0.1:8080",
    matched_upstreams: [],
    ...overrides,
  };
}

test("sanitizeContainerSiteName strips slashes and invalid chars cleanly", () => {
  assert.equal(sanitizeContainerSiteName("/my app@v2!"), "my-app-v2");
  assert.equal(sanitizeContainerSiteName("...web_api.1-"), "web_api.1");
});

test("deriveContainerUpstream prefers suggested_upstream then published port then network ip", () => {
  assert.equal(deriveContainerUpstream(makeContainer()), "127.0.0.1:8080");

  assert.equal(
    deriveContainerUpstream(
      makeContainer({
        suggested_upstream: null,
        ports: [
          {
            ip: "127.0.0.1",
            private_port: 3000,
            public_port: 3001,
            type: "tcp",
          },
        ],
      }),
    ),
    "127.0.0.1:3001",
  );

  assert.equal(
    deriveContainerUpstream(
      makeContainer({
        suggested_upstream: null,
        ports: [{ ip: null, private_port: 8080, public_port: null, type: "tcp" }],
        network_ips: ["172.18.0.5"],
      }),
    ),
    "172.18.0.5:8080",
  );

  assert.equal(
    deriveContainerUpstream(
      makeContainer({
        suggested_upstream: null,
        ports: [],
        network_ips: [],
      }),
    ),
    "",
  );
});

test("deriveContainerExposePlan extracts name, upstream, domains, dockerLabelSelector, and canExpose", () => {
  const plan = deriveContainerExposePlan(
    makeContainer({
      name: "/grafana-prod",
      labels: {
        "pingap.host": "grafana.internal",
        "pingap.label": "monitoring",
      },
    }),
  );
  assert.deepEqual(plan, {
    name: "grafana-prod",
    upstream: "127.0.0.1:8080",
    domains: "grafana.internal",
    dockerLabelSelector: "monitoring:80",
    canExpose: true,
  });

  const unexposedNoEndpoint = deriveContainerExposePlan(
    makeContainer({
      suggested_upstream: null,
      ports: [],
      network_ips: [],
      labels: undefined,
    }),
  );
  assert.equal(unexposedNoEndpoint.canExpose, false);
  assert.equal(unexposedNoEndpoint.domains, "");
  assert.equal(unexposedNoEndpoint.dockerLabelSelector, "");
});

test("formatDockerPorts and isContainerExposed format and detect matches cleanly", () => {
  assert.deepEqual(
    formatDockerPorts([
      { ip: "0.0.0.0", private_port: 80, public_port: 8080, type: "tcp" },
      { ip: "127.0.0.1", private_port: 443, public_port: 8443, type: "tcp" },
      { ip: null, private_port: 9090, public_port: null, type: "tcp" },
    ]),
    ["8080 -> 80/tcp", "127.0.0.1:8443 -> 443/tcp", "9090/tcp"],
  );

  assert.equal(isContainerExposed(makeContainer()), false);
  assert.equal(
    isContainerExposed(makeContainer({ matched_upstreams: ["web_up"] })),
    true,
  );
});
