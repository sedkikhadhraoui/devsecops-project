// k6 load test of the Webmail: login -> inbox -> read -> search -> compose.
//   PROFILE=smoke   short run used as a performance gate in CI
//   PROFILE=load    demo: ramp to 50 virtual users (~6 min), watch Grafana
//   PROFILE=stress  push until it breaks (~6 min, 200 VUs)
// Run: docker run --rm --network host -v "$PWD/load:/load" \
//        -e PROFILE=load grafana/k6:2.4.0 run /load/webmail.js
import http from "k6/http";
import { check, group, sleep } from "k6";

const BASE = __ENV.BASE_URL || "http://localhost:5000";
const PROFILE = __ENV.PROFILE || "smoke";

const PROFILES = {
  smoke: [{ duration: "30s", target: 5 }],
  load: [
    { duration: "1m", target: 10 },
    { duration: "2m", target: 50 },
    { duration: "2m", target: 50 },
    { duration: "1m", target: 0 },
  ],
  stress: [
    { duration: "2m", target: 100 },
    { duration: "2m", target: 200 },
    { duration: "2m", target: 0 },
  ],
};

export const options = {
  scenarios: {
    users: { executor: "ramping-vus", startVUs: 1, stages: PROFILES[PROFILE] },
  },
  // Performance gate: the run fails if these are not met
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<500"],
    checks: ["rate>0.99"],
  },
};

const USERS = [
  { u: "alice", p: __ENV.ALICE_PASSWORD || "alice-demo", to: "bob" },
  { u: "bob", p: __ENV.BOB_PASSWORD || "bob-demo", to: "alice" },
];

function csrfFrom(res) {
  const m = res.body.match(/name="csrf_token" value="([^"]+)"/);
  return m ? m[1] : "";
}

export default function () {
  const user = USERS[__VU % USERS.length];

  group("login", () => {
    const page = http.get(`${BASE}/login`, { tags: { name: "/login" } });
    const res = http.post(
      `${BASE}/login`,
      { username: user.u, password: user.p, csrf_token: csrfFrom(page) },
      { tags: { name: "/login" } },
    );
    check(res, { "logged in": (r) => r.status === 200 && r.url.includes("/inbox") });
  });
  sleep(1);

  let inbox;
  group("inbox", () => {
    inbox = http.get(`${BASE}/inbox`, { tags: { name: "/inbox" } });
    check(inbox, { "inbox ok": (r) => r.status === 200 });
  });
  sleep(1);

  group("read", () => {
    const m = inbox.body.match(/href="\/email\/(\d+)"/);
    if (m) {
      const r = http.get(`${BASE}/email/${m[1]}`, { tags: { name: "/email/:id" } });
      check(r, { "read ok": (x) => x.status === 200 });
    }
  });
  sleep(1);

  group("search", () => {
    const r = http.get(`${BASE}/search?q=hello`, { tags: { name: "/search" } });
    check(r, { "search ok": (x) => x.status === 200 });
  });

  group("compose", () => {
    const form = http.get(`${BASE}/compose`, { tags: { name: "/compose" } });
    const r = http.post(
      `${BASE}/compose`,
      {
        to: user.to,
        subject: `hello from VU ${__VU}`,
        body: `iteration ${__ITER}`,
        csrf_token: csrfFrom(form),
      },
      { tags: { name: "/compose" } },
    );
    check(r, { "sent": (x) => x.status === 200 && x.url.includes("/sent") });
  });
  sleep(2);

  const page = http.get(`${BASE}/inbox`);
  http.post(`${BASE}/logout`, { csrf_token: csrfFrom(page) }, { tags: { name: "/logout" } });
}
