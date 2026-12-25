const app = require("../backend/src/server");

module.exports = (req, res) => {
  if (req.url && req.url.startsWith("/api/")) {
    const withoutApi = req.url.replace(/^\/api/, "") || "/";
    req.url = withoutApi;
  }
  return app(req, res);
};