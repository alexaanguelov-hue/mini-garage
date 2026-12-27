import { handleAct } from "../../../lib/mini/server";

export async function POST(request: Request): Promise<Response> {
  return handleAct(request);
}
