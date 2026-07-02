import { api } from "./client";

export interface User {
  id: string;
  email: string;
  full_name: string;
}

export const authApi = {
  login: (email: string, password: string) =>
    api<User>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
      skipAuthRetry: true,
    }),

  me: () => api<User>("/auth/me"),

  logout: () => api<{ detail: string }>("/auth/logout", { method: "POST" }),

  // Sample protected endpoint for the dashboard demo.
  getSecret: () =>
    api<{ message: string; user_id: string; served_at: string }>("/api/secret"),
};
