# ghproxy

The API of GitHub with your login behind it, for programs that should not have
your login. It understands what a request does, decides by rules whether it may,
and writes it down. It is made for coding agents in sandboxes, and works with the
normal `gh`.

- **REST and GraphQL.** `gh pr merge` and `gh pr view` go to the same address. The
  proxy reads the GraphQL and tells them apart. It also finds out which repository
  an id belongs to, so rules about repositories hold there too.
- **Sessions.** Every client gets a token of its own, with its own rules and an end.
  The real token stays in the proxy.
- **Rules** by group (`comment`, `review`, `merge`, ... see [groups.yaml](groups.yaml)),
  path, mutation, repository, number and content. They allow, deny, or ask a person,
  limit how often, and can change what is sent.
- **An audit log** in JSON lines: who, what, which rule, and how it ended.

```
go build -o bin/ghproxy ./cmd/ghproxy
bin/ghproxy -config example.yaml        # -check only looks for mistakes
```

[example.yaml](example.yaml) shows most settings, and `config.go` explains all of them.

## Use it with gh

Let `gh` believe that it talks to GitHub, and send its requests to the proxy:

```
gh config set http_unix_socket /tmp/gh.sock      # listen: unix:/tmp/gh.sock
GH_TOKEN=<token of the session> gh pr view 12 -R owner/name
```

In a sandbox, let `socat` listen on the socket and forward it to the proxy. Other
clients can use `http://HOST:PORT` or `http://HOST:PORT/api/v3` as the address of the API.

## Sessions

```
curl -H "Authorization: Bearer $GHPROXY_ADMIN" localhost:7013/sessions \
  -d '{"name":"agent 7","policy":"agent","vars":{"repo":["o/r"],"task":["t1"],"pull":["12"]},"labels":{"task":"t1"},"seconds":3600}'
```

`DELETE /sessions` with `{"token": "..."}` ends one. In Go: `ghproxy.New`, `Open` or
`OpenWith`, `CloseSession`. `Options.Ask` decides about what a rule wants to ask, and
`Perform` sends it later if the answer takes longer than the client waits. An answer with a
`Reply` goes to the client as if GitHub had said it, and GitHub gets nothing: for a pull
request that you want to keep and open later, for example. The audit log has `replied` then.

## What to know

- For GraphQL, `repos` in a rule for **reading** looks at the top of the query. From one
  repository, a query can walk on to others. What a session may not read at all, the
  real login should not be able to read.
- All of a GraphQL request is refused when one part is.
- `code` changes files without git. Whoever may not push should not have it.

## License

[MIT](LICENSE)
