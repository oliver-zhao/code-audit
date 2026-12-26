/**
 * The forward proxy `code-audit fix --apply` gives the package manager: the
 * only way out of the child process that its configuration names.
 *
 * It listens on 127.0.0.1 on a port the system chooses, for as long as the
 * package manager runs, and does two things and nothing else:
 *
 * - `CONNECT host:port` (how an https registry is reached through a proxy):
 *   a tunnel is opened when the pair is one of the registries in use, and
 *   refused otherwise;
 * - a plain `http://host:port/...` request: forwarded when the pair is a
 *   registry that the operator's own file names with `http:`, and refused
 *   otherwise.
 *
 * A refused pair is recorded (the host and the port, nothing of the
 * request), so that the caller can end the attempts and name the host. A
 * refused name is never looked up: the proxy resolves the registries only.
 *
 * Whoever connects must present the token of this run
 * (`Proxy-Authorization`), which only the child process is given: another
 * local user cannot use the port, and with it the operator's upstream proxy.
 * When the operator's configuration names an upstream proxy, tunnels and
 * requests go through that one. Nothing is logged; credentials are held in
 * memory only.
 *
 * No dependency: `node:http`, `node:net`, `node:tls`.
 */
import { randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

/** An upstream proxy of the operator. */
export interface UpstreamProxy {
  /** `http:` (plain connection to the proxy) or `https:` (TLS to the proxy). */
  protocol: "http:" | "https:";
  host: string;
  port: number;
  /** Value of `Proxy-Authorization`, when the URL had credentials. */
  authorization?: string;
}

export interface RegistryProxyOptions {
  /** `host:port` pairs a tunnel is opened to (https registries). Default: none. */
  connect?: readonly string[];
  /** `host:port` pairs a plain http request is forwarded to. Default: none. */
  http?: readonly string[];
  /** The operator's upstream proxy for a target, or undefined for a direct connection. */
  upstream?: (target: { host: string; port: number; secure: boolean }) => UpstreamProxy | undefined;
  /** Time limit for reaching a target or an upstream proxy, in milliseconds. */
  connectTimeoutMs?: number;
}

export interface RegistryProxy {
  /** `http://code-audit:<token>@127.0.0.1:<port>`: what the child is given. */
  url: string;
  port: number;
  /** The token of this run (to keep it out of what is printed). */
  token: string;
  /** Replace the pairs that are let through (the registries of the lockfile at hand), and forget what was refused. */
  allow: (connect: readonly string[], http?: readonly string[]) => void;
  /**
   * Called for every pair that is refused, and for every allowed pair that
   * could not be reached, from now on (to stop the process that asked).
   */
  onRefused: (listener: ((target: string) => void) | undefined) => void;
  /** `host:port` pairs that were refused since the last `allow`, in the order they were first asked for. */
  refused: () => string[];
  /**
   * Allowed `host:port` pairs that could not be reached since the last
   * `allow`: the connection to the registry, or to the operator's upstream
   * proxy, failed or was not answered with a tunnel.
   */
  unreachable: () => string[];
  /** Number of tunnels and requests that were let through. */
  passed: () => number;
  /** Stop listening and close every connection. */
  close: () => Promise<void>;
}

const MAX_REFUSED = 50;
const MAX_HEADER_BYTES = 16 * 1024;
const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;
const USER = "code-audit";

/** `host:port` in the one spelling that is compared: lower case, no trailing dot, IPv6 in brackets. */
export function proxyTargetKey(host: string, port: number): string {
  let name = host.trim().toLowerCase().replace(/\.$/, "");
  if (name.startsWith("[") && name.endsWith("]")) name = name.slice(1, -1);
  return `${name.includes(":") ? `[${name}]` : name}:${port}`;
}

/** `host:port` of a CONNECT request line, or undefined when it is not one. */
function parseAuthority(text: string): { host: string; port: number } | undefined {
  const match = /^(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9._-]{1,255}):([0-9]{1,5})$/.exec(text);
  if (!match) return undefined;
  const port = Number(match[2]);
  if (port < 1 || port > 65535) return undefined;
  const host = (match[1] as string).replace(/^\[|\]$/g, "");
  return { host, port };
}

/** What is recorded of a refused target: printable characters, bounded. */
function recordable(text: string): string {
  return text.replace(/[^\x21-\x7e]/g, "?").slice(0, 300);
}

function sameToken(header: string | undefined, expected: string): boolean {
  if (typeof header !== "string") return false;
  const given = Buffer.from(header.trim());
  const wanted = Buffer.from(expected);
  return given.length === wanted.length && timingSafeEqual(given, wanted);
}

function quiet(socket: { on: (event: "error", listener: () => void) => unknown }): void {
  socket.on("error", () => undefined);
}

/**
 * A connection to `host:port`: direct, or a tunnel through the operator's
 * upstream proxy. `callback` gets the socket and the bytes the upstream
 * sent after its answer (none for a direct connection).
 */
function openTunnel(
  host: string,
  port: number,
  upstream: UpstreamProxy | undefined,
  timeoutMs: number,
  track: (socket: net.Socket) => void,
  callback: (error: Error | undefined, socket?: net.Socket, head?: Buffer) => void,
): void {
  let done = false;
  const finish = (error: Error | undefined, socket?: net.Socket, head?: Buffer): void => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    callback(error, socket, head);
  };
  const socket: net.Socket =
    upstream === undefined
      ? net.connect({ host, port })
      : upstream.protocol === "https:"
        ? tls.connect({ host: upstream.host, port: upstream.port, servername: net.isIP(upstream.host) ? undefined : upstream.host })
        : net.connect({ host: upstream.host, port: upstream.port });
  track(socket);
  const timer = setTimeout(() => {
    socket.destroy();
    finish(new Error("timeout"));
  }, timeoutMs);
  socket.once("error", (error) => {
    socket.destroy();
    finish(error);
  });
  socket.once(upstream?.protocol === "https:" ? "secureConnect" : "connect", () => {
    if (upstream === undefined) return finish(undefined, socket, Buffer.alloc(0));
    const authority = `${host.includes(":") ? `[${host}]` : host}:${port}`;
    socket.write(
      `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${upstream.authorization !== undefined ? `Proxy-Authorization: ${upstream.authorization}\r\n` : ""}\r\n`,
    );
    let received = Buffer.alloc(0);
    const onData = (chunk: Buffer): void => {
      received = Buffer.concat([received, chunk]);
      const end = received.indexOf("\r\n\r\n");
      if (end < 0) {
        if (received.length > MAX_HEADER_BYTES) {
          socket.destroy();
          finish(new Error("upstream proxy: answer too long"));
        }
        return;
      }
      socket.removeListener("data", onData);
      socket.pause();
      const status = /^HTTP\/1\.[01] ([0-9]{3})/.exec(received.subarray(0, end).toString("latin1"));
      if (!status || status[1] !== "200") {
        socket.destroy();
        return finish(new Error(`upstream proxy answered ${status ? status[1] : "nothing readable"}`));
      }
      finish(undefined, socket, received.subarray(end + 4));
    };
    socket.on("data", onData);
  });
}

/**
 * Start the proxy. Rejects when it cannot listen on the loopback interface:
 * the caller then starts no package manager.
 */
export function startRegistryProxy(options: RegistryProxyOptions): Promise<RegistryProxy> {
  let connectAllowed = new Set(options.connect ?? []);
  let httpAllowed = new Set(options.http ?? []);
  let listener: ((target: string) => void) | undefined;
  const timeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const token = randomBytes(24).toString("hex");
  const expected = `Basic ${Buffer.from(`${USER}:${token}`).toString("base64")}`;
  let refused: string[] = [];
  let unreachable: string[] = [];
  let passed = 0;
  const sockets = new Set<net.Socket>();
  const track = (socket: net.Socket): void => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  };
  const refuse = (key: string): void => {
    const text = recordable(key);
    if (refused.length < MAX_REFUSED && !refused.includes(text)) refused.push(text);
    try {
      listener?.(text);
    } catch {
      // the listener's own business
    }
  };

  const failed = (key: string): void => {
    const text = recordable(key);
    if (unreachable.length < MAX_REFUSED && !unreachable.includes(text)) unreachable.push(text);
    try {
      listener?.(text);
    } catch {
      // the listener's own business
    }
  };

  const server = http.createServer((request, response) => {
    quiet(request);
    quiet(response);
    const deny = (status: number, reason: string): void => {
      response.writeHead(status, { "content-type": "text/plain", connection: "close", ...(status === 407 ? { "proxy-authenticate": 'Basic realm="code-audit fix"' } : {}) });
      response.end(`${reason}\n`);
    };
    if (!sameToken(request.headers["proxy-authorization"], expected)) return deny(407, "code-audit fix: this proxy serves one process");
    let url: URL | undefined;
    try {
      url = new URL(request.url ?? "");
    } catch {
      url = undefined;
    }
    if (!url || url.protocol !== "http:" || url.username !== "" || url.password !== "") {
      refuse(url ? `${url.protocol}//${url.host}` : "(not a URL)");
      return deny(403, "code-audit fix: not a registry in use");
    }
    const port = url.port === "" ? 80 : Number(url.port);
    const key = proxyTargetKey(url.hostname, port);
    if (!httpAllowed.has(key)) {
      refuse(key);
      return deny(403, "code-audit fix: not a registry in use");
    }
    passed += 1;
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const upstream = options.upstream?.({ host, port, secure: false });
    const headers: http.OutgoingHttpHeaders = {};
    for (const [name, value] of Object.entries(request.headers)) {
      if (value === undefined || /^(?:proxy-|connection$|keep-alive$|te$|trailer$|upgrade$)/i.test(name)) continue;
      headers[name] = value;
    }
    // The host that was checked is the host that is asked: never the header the client sent.
    headers.host = url.host;
    headers.connection = "close";
    let outgoing: http.ClientRequest;
    if (upstream === undefined) {
      outgoing = http.request({ host, port, method: request.method, path: `${url.pathname}${url.search}`, headers, agent: false, timeout: timeoutMs });
    } else {
      if (upstream.authorization !== undefined) headers["proxy-authorization"] = upstream.authorization;
      const through = { host: upstream.host, port: upstream.port, method: request.method, path: url.href, headers, agent: false as const, timeout: timeoutMs };
      outgoing = upstream.protocol === "https:" ? https.request(through) : http.request(through);
    }
    outgoing.on("socket", (socket) => track(socket));
    outgoing.on("timeout", () => outgoing.destroy(new Error("timeout")));
    outgoing.on("error", () => {
      failed(key);
      if (!response.headersSent) deny(502, "code-audit fix: the registry could not be reached");
      else response.destroy();
    });
    outgoing.on("response", (answer) => {
      quiet(answer);
      const answerHeaders: http.OutgoingHttpHeaders = {};
      for (const [name, value] of Object.entries(answer.headers)) {
        if (value === undefined || /^(?:proxy-|connection$|keep-alive$|transfer-encoding$|te$|trailer$|upgrade$)/i.test(name)) continue;
        answerHeaders[name] = value;
      }
      answerHeaders.connection = "close";
      response.writeHead(answer.statusCode ?? 502, answerHeaders);
      answer.pipe(response);
    });
    request.pipe(outgoing);
  });

  server.on("connect", (request: http.IncomingMessage, client: net.Socket, head: Buffer) => {
    quiet(client);
    track(client);
    const answer = (status: string, extra = ""): void => {
      client.end(`HTTP/1.1 ${status}\r\nConnection: close\r\n${extra}\r\n`);
    };
    if (!sameToken(request.headers["proxy-authorization"], expected)) return answer("407 Proxy Authentication Required", 'Proxy-Authenticate: Basic realm="code-audit fix"\r\n');
    const target = parseAuthority(request.url ?? "");
    if (!target) {
      refuse(request.url ?? "(nothing)");
      return answer("403 Forbidden");
    }
    const key = proxyTargetKey(target.host, target.port);
    if (!connectAllowed.has(key)) {
      refuse(key);
      return answer("403 Forbidden");
    }
    passed += 1;
    const upstream = options.upstream?.({ host: target.host, port: target.port, secure: true });
    openTunnel(target.host, target.port, upstream, timeoutMs, track, (error, remote, rest) => {
      if (error || !remote) {
        failed(key);
        return answer("502 Bad Gateway");
      }
      quiet(remote);
      if (client.destroyed) return void remote.destroy();
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (rest && rest.length > 0) client.write(rest);
      if (head.length > 0) remote.write(head);
      remote.pipe(client);
      client.pipe(remote);
      remote.resume();
      remote.once("close", () => client.destroy());
      client.once("close", () => remote.destroy());
    });
  });
  server.on("clientError", (_error, socket) => {
    socket.destroy();
  });
  server.on("connection", (socket) => track(socket));

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    // The loopback interface only: nothing outside this machine reaches the port.
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      server.on("error", () => undefined);
      const address = server.address();
      if (address === null || typeof address === "string" || address.address !== "127.0.0.1") {
        server.close();
        return reject(new Error("the proxy is not listening on 127.0.0.1"));
      }
      // The child must not keep code-audit alive, nor the other way round.
      server.unref();
      resolve({
        url: `http://${USER}:${token}@127.0.0.1:${address.port}`,
        port: address.port,
        token,
        allow: (connect, plain = []) => {
          connectAllowed = new Set(connect);
          httpAllowed = new Set(plain);
          refused = [];
          unreachable = [];
        },
        onRefused: (next) => {
          listener = next;
        },
        refused: () => [...refused],
        unreachable: () => [...unreachable],
        passed: () => passed,
        close: () =>
          new Promise<void>((done) => {
            for (const socket of sockets) socket.destroy();
            server.close(() => done());
            server.closeAllConnections?.();
          }),
      });
    });
  });
}

/**
 * Whether a tunnel to `host:port` can be opened, directly or through
 * `upstream`: asked once before the first package-manager run, so that a
 * proxy that is not there is a refusal and not minutes of retries. Resolves
 * to undefined when it can, else to a short reason without any credential.
 */
export function probeTunnel(host: string, port: number, upstream: UpstreamProxy | undefined, timeoutMs = 15_000): Promise<string | undefined> {
  return new Promise((resolve) => {
    openTunnel(
      host,
      port,
      upstream,
      timeoutMs,
      () => undefined,
      (error, socket) => {
        socket?.destroy();
        const code = (error as NodeJS.ErrnoException | undefined)?.code;
        resolve(error ? (typeof code === "string" && /^[A-Z_]{1,30}$/.test(code) ? code : recordable(error.message).slice(0, 80).replace(/\?/g, " ")) : undefined);
      },
    );
  });
}

/** `host` is this machine: `localhost`, a name below it, or a loopback address. */
export function isLoopbackHost(host: string): boolean {
  const name = host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  return name === "localhost" || name.endsWith(".localhost") || name === "::1" || /^127(?:\.\d{1,3}){3}$/.test(name) || name === "::ffff:127.0.0.1";
}

// ---------------------------------------------------------------------------
// The operator's upstream proxy
// ---------------------------------------------------------------------------

/** Keys of an npmrc that say how the network is reached: never given to the child. */
const NPMRC_PROXY_KEY = /^(?:https?[-_]?proxy|proxy|no[-_]?proxy)$/i;

function npmrcPairs(text: string): Array<{ key: string; value: string; line: string }> {
  const pairs: Array<{ key: string; value: string; line: string }> = [];
  // A line ends where the ini parser of npm ends one: at a lone `\r` too.
  for (const line of text.split(/\r\n|[\r\n]/)) {
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#") || trimmed.startsWith(";")) continue;
    const equals = trimmed.indexOf("=");
    const unquote = (value: string): string => {
      const text = value.trim();
      const quote = text[0];
      return text.length >= 2 && (quote === '"' || quote === "'") && text.endsWith(quote) ? text.slice(1, -1) : text;
    };
    const key = unquote(equals < 0 ? trimmed : trimmed.slice(0, equals)).replace(/\[\]$/, "");
    pairs.push({ key, value: equals < 0 ? "true" : unquote(trimmed.slice(equals + 1)), line });
  }
  return pairs;
}

/**
 * `text` (the operator's npmrc) without the lines that set a proxy or
 * exempt hosts from one (`proxy`, `https-proxy`, `http-proxy`, `noproxy`,
 * in any spelling of those): the child reaches the network through the
 * built-in proxy alone. Every other line is kept as it is.
 */
export function withoutProxyKeys(text: string): string {
  const drop = new Set(npmrcPairs(text).filter((pair) => NPMRC_PROXY_KEY.test(pair.key)).map((pair) => pair.line));
  if (drop.size === 0) return text;
  // Split with the separators kept, so that every other byte stays.
  return text
    .split(/(\r\n|[\r\n])/)
    .filter((part, index, parts) => {
      if (index % 2 === 0) return !drop.has(part);
      return !drop.has(parts[index - 1] as string);
    })
    .join("");
}

export class UpstreamProxyError extends Error {}

function parseUpstream(value: string, where: string): UpstreamProxy {
  let url: URL;
  try {
    url = new URL(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(value) ? value : `http://${value}`);
  } catch {
    throw new UpstreamProxyError(`${where} is not a URL`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new UpstreamProxyError(`${where} is not an http or https proxy (${url.protocol.replace(/[^a-z0-9+.:-]/gi, "?").slice(0, 20)})`);
  }
  const port = url.port !== "" ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (host === "") throw new UpstreamProxyError(`${where} names no host`);
  const proxy: UpstreamProxy = { protocol: url.protocol, host, port };
  if (url.username !== "" || url.password !== "") {
    let user = url.username;
    let password = url.password;
    try {
      user = decodeURIComponent(user);
      password = decodeURIComponent(password);
    } catch {
      // taken as written
    }
    proxy.authorization = `Basic ${Buffer.from(`${user}:${password}`).toString("base64")}`;
  }
  return proxy;
}

/** `host` is exempt by a `NO_PROXY` list: `*`, the name itself, or a domain it ends in. */
function exempt(host: string, list: readonly string[]): boolean {
  const name = host.toLowerCase();
  return list.some((item) => {
    const entry = item.trim().toLowerCase().replace(/:\d+$/, "").replace(/^\*?\./, "");
    if (entry === "") return false;
    return item.trim() === "*" || name === entry || name.endsWith(`.${entry}`);
  });
}

/**
 * The upstream proxy the operator's configuration names, as a function of
 * the target: from the `--npmrc` file (`https-proxy`, `proxy`, `noproxy`)
 * and, where that says nothing, from the environment (`HTTPS_PROXY`,
 * `HTTP_PROXY`, `NO_PROXY` and their lower-case forms), in the order npm
 * reads them. Throws `UpstreamProxyError` (a message without the value: a
 * proxy URL can hold a password) for a value that is not an http or https
 * URL.
 */
export function upstreamProxyOf(
  env: Record<string, string | undefined>,
  operatorNpmrc: string | undefined,
): { describe: "none" | "environment" | "operator-npmrc"; select: NonNullable<RegistryProxyOptions["upstream"]> } {
  const file = new Map<string, string>();
  for (const pair of npmrcPairs(operatorNpmrc ?? "")) {
    if (NPMRC_PROXY_KEY.test(pair.key)) file.set(pair.key.toLowerCase().replace(/[-_]/g, ""), pair.value);
  }
  const set = (value: string | undefined): value is string => typeof value === "string" && value !== "" && value !== "null" && value !== "false";
  const first = (candidates: ReadonlyArray<readonly [string, string | undefined]>): UpstreamProxy | undefined => {
    for (const [where, value] of candidates) {
      // `false` in the file switches the proxy off, as it does for npm.
      if (value === "false" && where.startsWith("--npmrc")) return undefined;
      if (set(value)) return parseUpstream(value, where);
    }
    return undefined;
  };
  const fromFile = (key: string): readonly [string, string | undefined] => [`--npmrc ${key}`, file.get(key.replace(/-/g, ""))];
  const fromEnv = (name: string): readonly [string, string | undefined] => [name, env[name]];
  const plain = first([fromFile("proxy"), fromFile("http-proxy"), fromEnv("HTTP_PROXY"), fromEnv("http_proxy")]);
  const secure = first([fromFile("https-proxy"), fromFile("proxy"), fromFile("http-proxy"), fromEnv("HTTPS_PROXY"), fromEnv("https_proxy"), fromEnv("HTTP_PROXY"), fromEnv("http_proxy")]);
  const noProxy = [file.get("noproxy"), env.NO_PROXY, env.no_proxy].filter(set).flatMap((value) => value.split(","));
  const fromNpmrc = ["proxy", "httpproxy", "httpsproxy"].some((key) => set(file.get(key)));
  return {
    describe: plain === undefined && secure === undefined ? "none" : fromNpmrc ? "operator-npmrc" : "environment",
    // A registry on this machine is not reached through a proxy somewhere else.
    select: (target) => (isLoopbackHost(target.host) || exempt(target.host, noProxy) ? undefined : target.secure ? secure : plain),
  };
}
