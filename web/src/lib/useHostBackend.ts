import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import type { Host } from "./types";

export function useHostBackend() {
  const { data } = useQuery({ queryKey: ["hosts"], queryFn: () => api.get<Host[]>("/api/hosts") });
  return (hostId?: string) => data?.find((h) => h.id === hostId)?.backend;
}
