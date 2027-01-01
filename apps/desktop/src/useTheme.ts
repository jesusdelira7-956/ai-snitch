import { useEffect, useState } from "react";
import { emit, listen } from "@tauri-apps/api/event";

export type Theme = "dark" | "light";

const STORAGE_KEY = "ai-snitch-theme";
const THEME_EVENT = "ai-snitch://theme";

function readInitialTheme(): Theme {
  try {
    return localStorage.getItem(STORAGE_KEY) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(readInitialTheme);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.style.colorScheme = theme;
  }, [theme]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY && (e.newValue === "light" || e.newValue === "dark")) {
        setTheme(e.newValue);
      }
    };
    window.addEventListener("storage", onStorage);

    const unlisten = listen<Theme>(THEME_EVENT, (ev) => {
      if (ev.payload === "light" || ev.payload === "dark") {
        setTheme(ev.payload);
      }
    });

    return () => {
      window.removeEventListener("storage", onStorage);
      unlisten.then((fn) => fn());
    };
  }, []);

  function toggleTheme() {
    const next: Theme = theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // ignore storage errors
    }
    setTheme(next);
    emit(THEME_EVENT, next).catch(() => {});
  }

  return { theme, toggleTheme };
}
