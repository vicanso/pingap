import React from "react";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { RouterProvider } from "react-router-dom";
import { ThemeProvider } from "@/components/theme-provider";
import router from "@/routers";

export default function Home() {
  return (
    <React.StrictMode>
      <ThemeProvider storageKey="vite-ui-theme">
        <TooltipProvider delayDuration={180} skipDelayDuration={300}>
          <Toaster />
          <RouterProvider router={router} />
        </TooltipProvider>
      </ThemeProvider>
    </React.StrictMode>
  );
}
