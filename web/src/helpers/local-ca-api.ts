import request from "@/helpers/request";

export interface LocalCaResponse {
  pem: string;
  instructions: string;
}

export async function fetchLocalCaCertificate(): Promise<LocalCaResponse> {
  const { data } = await request.get<LocalCaResponse>("/certificates/local-ca");
  return data;
}
