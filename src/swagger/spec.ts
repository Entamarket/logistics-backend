import { swaggerComponents } from "./components";
import { openApiPaths } from "./paths";

const port = process.env.PORT || "4000";
const serverUrl = process.env.SWAGGER_SERVER_URL || `http://localhost:${port}`;

export const openApiSpec = {
  openapi: "3.0.3",
  info: {
    title: "Entamarket Logistics API",
    version: "1.0.0",
    description: [
      "REST API for the Entamarket logistics platform.",
      "",
      "**Authentication:** Most routes use an httpOnly `token` cookie set by `POST /api/auth/login`.",
      "In Swagger UI, log in via `/api/auth/login` first (browser), or add `Cookie: token=<jwt>` manually.",
      "",
      "**WebSocket:** `ws://<host>/ws?token=<jwt>` — obtain JWT from `GET /api/auth/ws-token`.",
      "Server-to-client messages are JSON objects with an `event` field:",
      "",
      "- `connected` — sent once after the connection is authenticated. Payload: `{ event }`.",
      "- `notification` — a new in-app notification. Payload: `{ event, notification }` (see `Notification` schema).",
      "- `unread_count` — the user's unread notification count changed. Payload: `{ event, count }`.",
      "- `rider_location` — the assigned rider's GPS position changed (sent to the shipment owner while the shipment is `awaiting_rider_response`, `rider_assigned`, `picked_up`, or `in_transit`; triggered by `PATCH /api/riders/me/location`). Payload: `{ event, shipmentId, longitude, latitude }`.",
    ].join("\n"),
  },
  servers: [{ url: serverUrl, description: "API server" }],
  tags: [
    { name: "Health", description: "Server status" },
    { name: "Auth", description: "Signup, login, password reset" },
    { name: "Shipments", description: "Create and manage deliveries" },
    { name: "Riders", description: "Rider profile and admin rider management" },
    { name: "Notifications", description: "In-app notifications" },
    { name: "Feedback", description: "Post-delivery ratings" },
    { name: "Complaints", description: "Client and rider complaints" },
    { name: "Contact", description: "Public landing-page contact form" },
    { name: "Admin", description: "Admin dashboard APIs" },
    { name: "Payments", description: "Paystack webhooks and payment flows" },
  ],
  paths: openApiPaths,
  components: swaggerComponents,
};
