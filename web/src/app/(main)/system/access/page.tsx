"use client";

import { useCallback, useEffect, useState } from "react";

import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";

type Dict = Record<string, any>;

export default function AccessPage() {
  const [users, setUsers] = useState<Dict[]>([]);
  const [tokens, setTokens] = useState<Dict[]>([]);
  const [events, setEvents] = useState<Dict[]>([]);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("readonly");
  const [tokenName, setTokenName] = useState("");
  const [tokenRole, setTokenRole] = useState("readonly");
  const [secret, setSecret] = useState("");
  const [msg, setMsg] = useState("");

  const load = useCallback(() => {
    api
      .users()
      .then((r) => setUsers(r.users ?? []))
      .catch(() => undefined);
    api
      .tokens()
      .then((r) => setTokens(r.tokens ?? []))
      .catch(() => undefined);
    api
      .auditEvents(50)
      .then((r) => setEvents(r.events ?? []))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function createUser() {
    setMsg("");
    try {
      await api.createUser({ username, password, role });
      setUsername("");
      setPassword("");
      setMsg(t("User created"));
      load();
    } catch (e) {
      setMsg(String(e));
    }
  }

  async function createToken() {
    setMsg("");
    try {
      const r = await api.createToken({ name: tokenName, role: tokenRole });
      setSecret(r.secret ?? "");
      setTokenName("");
      setMsg(t("Token created"));
      load();
    } catch (e) {
      setMsg(String(e));
    }
  }

  return (
    <div className="space-y-4 p-6">
      <PageHeader title={t("Access control")} description={t("Users, API tokens and audit log")} />
      {msg && <div className="text-sm text-muted-foreground">{msg}</div>}
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>{t("Create user")}</CardHeader>
          <CardContent className="space-y-2">
            <Input placeholder={t("Username")} value={username} onChange={(e) => setUsername(e.target.value)} />
            <Input
              type="password"
              placeholder={t("Password")}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <select
              className="w-full rounded border bg-background px-2 py-1 text-sm"
              value={role}
              onChange={(e) => setRole(e.target.value)}
            >
              <option value="readonly">readonly</option>
              <option value="operator">operator</option>
              <option value="admin">admin</option>
            </select>
            <Button onClick={createUser}>{t("Create")}</Button>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>{t("Create token")}</CardHeader>
          <CardContent className="space-y-2">
            <Input placeholder={t("Token name")} value={tokenName} onChange={(e) => setTokenName(e.target.value)} />
            <select
              className="w-full rounded border bg-background px-2 py-1 text-sm"
              value={tokenRole}
              onChange={(e) => setTokenRole(e.target.value)}
            >
              <option value="readonly">readonly</option>
              <option value="operator">operator</option>
              <option value="admin">admin</option>
            </select>
            <Button onClick={createToken}>{t("Create token")}</Button>
            {secret && (
              <div className="space-y-1">
                <div className="text-sm text-muted-foreground">{t("New token (copy now)")}</div>
                <Input readOnly value={secret} />
              </div>
            )}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>{t("Users")}</CardHeader>
        <CardContent className="space-y-2 text-sm">
          {users.map((u) => (
            <div key={u.id} className="flex items-center justify-between gap-2">
              <span>
                {u.username} · {u.role} {u.disabled ? `· ${t("Disabled")}` : ""}
              </span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => api.updateUser(u.id, { disabled: !u.disabled }).then(load)}
                >
                  {u.disabled ? t("Enable") : t("Disable")}
                </Button>
                <Button size="sm" variant="outline" onClick={() => api.deleteUser(u.id).then(load)}>
                  {t("Delete")}
                </Button>
              </div>
            </div>
          ))}
          {users.length === 0 && <div className="text-muted-foreground">{t("No data")}</div>}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>{t("Tokens")}</CardHeader>
        <CardContent className="space-y-2 text-sm">
          {tokens.map((tok) => (
            <div key={tok.id} className="flex items-center justify-between gap-2">
              <span>
                {tok.name} · {tok.role} · {tok.username} {tok.revoked_at ? `· ${t("Revoked")}` : ""}
              </span>
              {!tok.revoked_at && (
                <Button size="sm" variant="outline" onClick={() => api.revokeToken(tok.id).then(load)}>
                  {t("Revoke")}
                </Button>
              )}
            </div>
          ))}
          {tokens.length === 0 && <div className="text-muted-foreground">{t("No data")}</div>}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>{t("Audit log")}</CardHeader>
        <CardContent className="space-y-1 text-sm">
          {events.map((e) => (
            <div key={e.id} className="flex justify-between gap-2">
              <span>
                {e.actor} · {e.action} · {e.target}
              </span>
              <span className="text-muted-foreground">{String(e.ts ?? "").slice(0, 19)}</span>
            </div>
          ))}
          {events.length === 0 && <div className="text-muted-foreground">{t("No data")}</div>}
        </CardContent>
      </Card>
    </div>
  );
}
