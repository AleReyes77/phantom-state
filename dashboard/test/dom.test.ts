import { describe, expect, it } from "vitest";
import { fmt, h, icon, plural, tile } from "../src/dom";

describe("dom helpers", () => {
  it("never interprets text as markup", () => {
    const evil = '<img src=x onerror="alert(1)">';
    const el = h("p", { title: evil }, evil);
    expect(el.querySelector("img")).toBeNull();
    expect(el.textContent).toBe(evil);
    expect(el.getAttribute("title")).toBe(evil);
  });

  it("wires events, booleans and nested children", () => {
    let clicks = 0;
    const b = h("button", { onclick: () => clicks++, disabled: false, "aria-pressed": "true" }, "a", [h("b", {}, "b"), null, false], 3);
    b.click();
    expect(clicks).toBe(1);
    expect(b.hasAttribute("disabled")).toBe(false);
    expect(b.textContent).toBe("ab3");
  });

  it("formats values for people", () => {
    expect(fmt(true)).toBe("true");
    expect(fmt(null)).toBe("—");
    expect(plural(1, "state")).toBe("1 state");
    expect(plural(1200, "state")).toBe("1,200 states");
  });

  it("draws icons as hidden SVG and tiles as text", () => {
    const svg = icon("ghost", 20);
    expect(svg.namespaceURI).toBe("http://www.w3.org/2000/svg");
    expect(svg.getAttribute("aria-hidden")).toBe("true");
    expect(svg.getAttribute("width")).toBe("20");
    expect(svg.children.length).toBeGreaterThan(0);
    const evil = "<b>x</b>";
    const t = tile(evil, 0, evil, "bad");
    expect(t.querySelector("b")).toBeNull();
    expect(t.className).toBe("tile bad");
    expect(t.querySelector(".tile-value")?.textContent).toBe("0");
  });
});
