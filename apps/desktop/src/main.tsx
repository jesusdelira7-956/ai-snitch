import React from "react";
import ReactDOM from "react-dom/client";
import "./index.css";
import App from "./App";
import PromptPopup from "./PromptPopup";

const params = new URLSearchParams(window.location.search);
const isPrompt = params.get("window") === "prompt";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>{isPrompt ? <PromptPopup /> : <App />}</React.StrictMode>
);
