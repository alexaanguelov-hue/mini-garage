import { handleState } from "../../../lib/mini/server";

export async function POST(request: Request): Promise<Response> {
  return handleState(request);
}
