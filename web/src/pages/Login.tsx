import { useI18n } from "@/i18n";
import { useTranslation } from "react-i18next";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import React from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { saveLoginToken } from "@/states/token";
import useBasicState from "@/states/basic";
import { goToHome } from "@/routers";
import useConfigState from "@/states/config";
import HTTPError from "@/helpers/http-error";
import { formatError } from "@/helpers/util";
import { useShallow } from "zustand/react/shallow";
import { toast } from "sonner";
import Logo from "@/assets/pingap.png";
import { useTheme } from "@/components/theme-provider";
import { cn } from "@/lib/utils";
import {
  Eye,
  EyeOff,
  KeyRound,
  LoaderCircle,
  Monitor,
  Moon,
  Sun,
} from "lucide-react";

function resolveSafeReturnPath(raw: string): string | null {
  const trimmed = raw.trim();
  if (/^#\/(?!\/|login(?:[/?#]|$))/.test(trimmed)) {
    return trimmed.slice(1);
  }
  if (/^\/(?!\/|login(?:[/?#]|$))/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

export default function Login() {
  const loginI18n = useI18n("login");
  const { t, i18n } = useTranslation();
  const { theme, setTheme } = useTheme();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [account, setAccount] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [totp, setTotp] = React.useState("");
  const [totpRequired, setTotpRequired] = React.useState(false);
  const [showPassword, setShowPassword] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const totpInputRef = React.useRef<HTMLInputElement | null>(null);
  const [fetchBasicInfo, totpEnabled, basicVersion] = useBasicState(
    useShallow((state) => [
      state.fetch,
      state.data.totp_enabled,
      state.data.version,
    ]),
  );
  const [fetchConfig] = useConfigState(useShallow((state) => [state.fetch]));
  const showTotp = Boolean(totpEnabled || totpRequired);
  const isZh = i18n.language === "zh" || i18n.language.startsWith("zh");
  const handleLogin = async () => {
    if (loading) return;
    setLoading(true);
    try {
      const trimmedAccount = account.trim();
      const trimmedTotp = totp.trim();
      await saveLoginToken(trimmedAccount, password);
      await fetchBasicInfo(
        showTotp && trimmedTotp ? trimmedTotp : undefined,
        true,
      );
      await fetchConfig();
      let rawReturn = "";
      try {
        rawReturn =
          searchParams.get("redirect") ||
          window.sessionStorage.getItem("pingap:returnTo") ||
          "";
        window.sessionStorage.removeItem("pingap:returnTo");
      } catch {
        rawReturn = searchParams.get("redirect") || "";
      }
      const returnPath = resolveSafeReturnPath(rawReturn);
      if (returnPath) {
        navigate(returnPath, { replace: true });
      } else {
        goToHome();
      }
    } catch (err) {
      if (err instanceof HTTPError && err.status === 401 && err.totpRequired) {
        setTotpRequired(true);
        if (!totp) {
          toast.info(loginI18n("totpRequiredHint"));
        } else {
          toast.error(loginI18n("fail"), {
            description: formatError(err),
          });
        }
        requestAnimationFrame(() => {
          totpInputRef.current?.focus();
        });
        return;
      }
      toast.error(loginI18n("fail"), {
        description: formatError(err),
      });
    } finally {
      setLoading(false);
    }
  };
  // Top aligned rather than centred, and high on the page: this route renders
  // without the app shell, so the 96px gap that used to line the card up under
  // the header is now the padding itself and the card lands in the same place.
  return (
    <div className="bg-login-grid min-h-svh overflow-auto overscroll-contain bg-background">
      <div className="mx-auto w-full max-w-[400px] pt-[max(6rem,calc(2rem+env(safe-area-inset-top)))] pr-[max(1rem,env(safe-area-inset-right))] pb-[max(2.5rem,env(safe-area-inset-bottom))] pl-[max(1rem,env(safe-area-inset-left))]">
        <div className="mb-5 flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-md border border-border bg-card">
              <img src={Logo} alt="" className="size-5 rounded-sm" />
            </span>
            <span className="shrink-0 text-[15px] font-semibold tracking-tight">
              Pingap
            </span>
            <span
              className="machine ml-0.5 truncate rounded border border-border bg-card px-1.5 py-0.5 text-[10px] font-medium tracking-wider text-muted-foreground"
              title={
                basicVersion
                  ? `${loginI18n("consoleBadge")} v${basicVersion}`
                  : loginI18n("consoleBadge")
              }
            >
              {basicVersion
                ? `${loginI18n("consoleBadge")} v${basicVersion}`
                : loginI18n("consoleBadge")}
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <div className="inline-flex items-center rounded-md border border-border bg-muted/75 p-0.5 text-[11px] dark:bg-canvas">
              <button
                type="button"
                aria-pressed={isZh}
                onClick={() => i18n.changeLanguage("zh")}
                className={cn(
                  "cursor-pointer rounded-sm px-1.5 py-0.5 font-medium transition-[color,background-color,transform] duration-150 ease-out active:scale-[0.98]",
                  isZh
                    ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                中文
              </button>
              <button
                type="button"
                aria-pressed={!isZh}
                onClick={() => i18n.changeLanguage("en")}
                className={cn(
                  "cursor-pointer rounded-sm px-1.5 py-0.5 font-medium transition-[color,background-color,transform] duration-150 ease-out active:scale-[0.98]",
                  !isZh
                    ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                EN
              </button>
            </div>
            <div className="inline-flex items-center rounded-md border border-border bg-muted/75 p-0.5 dark:bg-canvas">
              {(
                [
                  { id: "light", Icon: Sun, label: t("themeLight") },
                  { id: "dark", Icon: Moon, label: t("themeDark") },
                  { id: "system", Icon: Monitor, label: t("themeSystem") },
                ] as const
              ).map(({ id, Icon, label }) => {
                const active = theme === id;
                return (
                  <button
                    key={id}
                    type="button"
                    aria-label={label}
                    aria-pressed={active}
                    title={label}
                    onClick={() => setTheme(id)}
                    className={cn(
                      "cursor-pointer rounded-sm p-1 transition-[color,background-color,transform] duration-150 ease-out active:scale-[0.98]",
                      active
                        ? "bg-card text-foreground shadow-2xs dark:bg-surface-subtle"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    <Icon className="size-3.5" />
                  </button>
                );
              })}
            </div>
          </div>
        </div>
        <Card className="w-full border-border">
          <CardHeader className="space-y-0 px-5 pt-5 pb-4">
            <h1 className="text-xl leading-7 font-semibold tracking-tight">
              {loginI18n("title")}
            </h1>
            <CardDescription className="mt-1.5 text-[13px]">
              {loginI18n("description")}
            </CardDescription>
          </CardHeader>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleLogin();
            }}
          >
            <CardContent className="space-y-4 px-5 pb-0">
              <div className="space-y-2">
                <Label htmlFor="account">{loginI18n("account")}</Label>
                <Input
                  id="account"
                  autoFocus
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  enterKeyHint="next"
                  autoComplete="username"
                  className="machine h-10"
                  value={account}
                  onChange={(e) => {
                    setAccount(e.target.value);
                  }}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="password">{loginI18n("password")}</Label>
                <div className="relative">
                  <Input
                    id="password"
                    type={showPassword ? "text" : "password"}
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    enterKeyHint={showTotp ? "next" : "go"}
                    autoComplete="current-password"
                    className="machine h-10 pr-9"
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                    }}
                  />
                  <button
                    type="button"
                    aria-label={loginI18n(
                      showPassword ? "hidePassword" : "showPassword",
                    )}
                    title={loginI18n(
                      showPassword ? "hidePassword" : "showPassword",
                    )}
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer rounded-sm p-1 text-muted-foreground hover:text-foreground"
                  >
                    {showPassword ? (
                      <EyeOff className="size-4" />
                    ) : (
                      <Eye className="size-4" />
                    )}
                  </button>
                </div>
              </div>
              {showTotp && (
                <div className="space-y-2">
                  <Label htmlFor="totp" className="flex items-center gap-1.5">
                    <KeyRound className="size-3.5 text-signal" />
                    <span>{loginI18n("totp")}</span>
                  </Label>
                  <Input
                    id="totp"
                    ref={totpInputRef}
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    maxLength={6}
                    pattern="[0-9]*"
                    enterKeyHint="go"
                    placeholder="000000"
                    className="machine h-11 border-signal/70 text-lg tracking-[0.28em] focus-visible:border-signal"
                    value={totp}
                    onChange={(e) => {
                      setTotp(e.target.value.replace(/\D/g, "").slice(0, 6));
                    }}
                  />
                  <p className="text-xs text-muted-foreground">
                    {loginI18n("totpHint")}
                  </p>
                </div>
              )}
            </CardContent>
            <CardFooter className="px-5 pt-5 pb-5">
              <Button
                type="submit"
                className="h-10 w-full cursor-pointer"
                disabled={
                  loading ||
                  !account.trim() ||
                  !password ||
                  (showTotp && totp.trim().length < 6)
                }
              >
                {loading && (
                  <LoaderCircle className="mr-2 size-4 animate-spin" />
                )}
                {loginI18n("submit")}
              </Button>
            </CardFooter>
          </form>
        </Card>
        <footer className="machine mt-4 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 px-1 text-[11px] text-muted-foreground">
          <span className="truncate">
            {showTotp
              ? `${loginI18n("securityFooter")} · ${loginI18n("securityFooterTotp")}`
              : loginI18n("securityFooter")}
          </span>
          <span
            className="truncate"
            title={
              typeof window !== "undefined"
                ? window.location.hostname || "127.0.0.1"
                : "127.0.0.1"
            }
          >
            {typeof window !== "undefined"
              ? window.location.hostname || "127.0.0.1"
              : "127.0.0.1"}
          </span>
        </footer>
      </div>
    </div>
  );
}
