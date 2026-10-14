import { Router } from "express";
import multer from "multer";
import { ShipmentController } from "./shipment.controller";
import { authMiddleware, AuthRequest } from "../../shared/middlewares/auth.middleware";

const router = Router();
const shipmentController = new ShipmentController();

const deliveryProofUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
});

router.post("/", authMiddleware, (req, res) =>
  shipmentController.createShipment(req as AuthRequest, res)
);

router.get("/", authMiddleware, (req, res) =>
  shipmentController.getShipments(req as AuthRequest, res)
);

router.get("/rider/me", authMiddleware, (req, res) =>
  shipmentController.getShipmentsForRider(req as AuthRequest, res)
);

router.get("/rider/me/address-book", authMiddleware, (req, res) =>
  shipmentController.getRiderAddressBook(req as AuthRequest, res)
);

router.post("/estimate-price", authMiddleware, (req, res) =>
  shipmentController.estimateShipmentPrice(req as AuthRequest, res)
);

router.get("/track/:id", (req, res) => shipmentController.getPublicStatus(req as AuthRequest, res));

router.post("/:id/payment/initialize", authMiddleware, (req, res) =>
  shipmentController.initializeShipmentPayment(req as AuthRequest, res)
);

router.post("/:id/payment/verify", authMiddleware, (req, res) =>
  shipmentController.verifyShipmentPayment(req as AuthRequest, res)
);

router.get("/:id/tracking", authMiddleware, (req, res) =>
  shipmentController.getTracking(req as AuthRequest, res)
);

router.get("/:id", authMiddleware, (req, res) =>
  shipmentController.getShipmentById(req as AuthRequest, res)
);

router.patch("/:id/picked-up", authMiddleware, (req, res) =>
  shipmentController.markPickedUp(req as AuthRequest, res)
);

router.patch("/:id/in-transit", authMiddleware, (req, res) =>
  shipmentController.markInTransit(req as AuthRequest, res)
);

router.patch("/:id/rider/accept", authMiddleware, (req, res) =>
  shipmentController.acceptRiderOffer(req as AuthRequest, res)
);

router.patch("/:id/rider/reject", authMiddleware, (req, res) =>
  shipmentController.rejectRiderOffer(req as AuthRequest, res)
);

router.patch("/:id/delivered", authMiddleware, (req, res) =>
  shipmentController.markDelivered(req as AuthRequest, res)
);

router.post(
  "/:id/delivery-proof",
  authMiddleware,
  deliveryProofUpload.single("photo"),
  (req, res) => shipmentController.uploadDeliveryProof(req as AuthRequest, res)
);

router.patch("/:id/confirm-receipt", authMiddleware, (req, res) =>
  shipmentController.confirmSenderReceipt(req as AuthRequest, res)
);

export default router;
