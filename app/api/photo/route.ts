import { handlePhoto } from "../../../lib/mini/server";

export const dynamic = "force-dynamic";

export async function GET(request: Request): Promise<Response> {
  return handlePhoto(request);
}
