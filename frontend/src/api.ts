const API_BASE_URL = import.meta.env.VITE_API_URL || "https://nexus-cloudsecops-api.onrender.com";

export function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const token = sessionStorage.getItem("nexus_access_token");
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return fetch(input, { ...init, headers });
}
