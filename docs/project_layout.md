csn-vigil
├── cmd/app/main.go
├── internal/
│   ├── bus/
│   │   ├── event.go
│   │   ├── bus.go
│   │   └── bus_test.go
│   ├── store/
│   │   ├── sqlite.go
│   │   ├── migrations.go
│   │   ├── repository.go
│   │   └── sqlite_test.go
│   ├── module/
│   │   ├── module.go
│   │   ├── registry.go
│   │   └── ratelimit.go
│   ├── modules/
│   │   ├── osint/
│   │   │   ├── dns.go
│   │   │   ├── crtsh.go
│   │   │   ├── http_probe.go
│   │   │   └── osint_test.go
│   │   ├── intel/
│   │   │   ├── kev.go
│   │   │   ├── osv.go
│   │   │   └── intel_test.go
│   │   └── correlator/
│   │       ├── cve_matcher.go
│   │       ├── dep_parser.go
│   │       └── matcher_test.go
│   └── web/
│       ├── server.go
│       ├── handlers.go
│       ├── sse.go
│       ├── web_test.go
│       ├── templates/
│       │   ├── layout.html
│       │   ├── dashboard.html
│       │   ├── radar.html
│       │   ├── events.html
│       │   └── modules.html
│       └── static/
│           ├── app.css
│           └── app.js
└── go.mod