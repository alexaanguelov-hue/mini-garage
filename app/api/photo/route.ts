import { connection } from "next/server";
import { handlePhoto } from "../../../lib/mini/server";

export async function GET(request: Request): Promise<Response> {
  await connection();
  return handlePhoto(request);
}
