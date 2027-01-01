"""One drawing for each technique, 320 by 200. A letter in `class` picks a colour of the GitHub feature the drawing stands in (site/worlds.css):
k ink, p second colour, w light, g background, x the attacker's part; n, np, nw, nx are lines in those colours. The hook marks what the attacker put there."""
import math


def hook(x, y, height=36):
    return f'<use href="#hk" x="{x}" y="{y}" width="{height * 2 / 3:g}" height="{height}"/>'


def box(x, y, w, h, kind, r=0, more=""):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}"{f" rx={chr(34)}{r}{chr(34)}" if r else ""} class="{kind}"{more}/>'


def ring(x, y, r, kind):
    return f'<circle cx="{x}" cy="{y}" r="{r}" class="{kind}"/>'


def line(d, kind="n", more=""):
    return f'<path d="{d}" class="{kind}"{more}/>'


def word(x, y, text, kind="k", size=16, more=""):
    return f'<text x="{x}" y="{y}" class="{kind}" font-size="{size}"{more}>{text}</text>'


def star(x, y, r, kind):
    points = " ".join(f"{x + (r if i % 2 == 0 else r * 0.42) * math.sin(math.pi * i / 5):.1f},{y - (r if i % 2 == 0 else r * 0.42) * math.cos(math.pi * i / 5):.1f}"
                      for i in range(10))
    return f'<polygon points="{points}" class="{kind}"/>'


def folder(x, y, kind, s=1.0):
    return line(f"M{x} {y}h{22 * s:g}l{8 * s:g} {8 * s:g}h{30 * s:g}v{36 * s:g}h{-60 * s:g}z", kind)


def person(x, y, kind, s=1.0):
    return ring(x, y, 13 * s, kind) + line(f"M{x - 24 * s:g} {y + 46 * s:g}c0-{38 * s:g} {48 * s:g}-{38 * s:g} {48 * s:g} 0z", kind)


def table_fork(x, y, kind):
    return line(f"M{x} {y}v26c0 12 8 14 8 24v62h10v-62c0-10 8-12 8-24v-26h-5v24h-5v-24h-6v24h-5v-24z", kind)


def grid():
    out, tall = "", (1, 2, 1, 3, 2, 3, 1, 2, 3, 3, 2)
    for column, n in enumerate(tall):
        for row in range(4):
            x, y = 24 + column * 25, 92 + row * 25
            out += box(x, y, 20, 20, "k" if row >= 4 - n else "w", 3)
        out += line(f"M{34 + column * 25} 88v-{8 * n}m0 4c-8 0-9-6-9-9m9 9c8 0 9-6 9-9", "n thin")
    return out


DRAWINGS = {
    # README: paper, and what lies on it
    "readme-paste-trap": box(30, 142, 260, 30, "p", 4) + line("M58 142v-14h60v14", "n") + line("M250 142C250 60 120 30 92 84", "n fat") + line("M250 142c-16-30 16-30 0-60", "n")
        + box(50, 70, 92, 54, "k", 5) + word(60, 104, "&gt; paste", "w mono", 15) + hook(150, 66, 50),
    "hot-swap": box(70, 14, 180, 172, "w", 4) + line("M92 42h96M92 62h136M92 152h120M92 168h70", "np") + line("M86 88h148v40h-148z", "n dash")
        + box(150, 90, 150, 36, "x", 4) + word(166, 114, "new host", "w", 18) + box(8, 138, 112, 34, "k", 4, ' transform="rotate(-16 60 155)"') + word(24, 161, "old host", "w", 16, ' transform="rotate(-16 60 155)"') + hook(284, 52, 42),
    "working-decoy": line("M84 92c-4-40 44-54 60-28 6 12 2 24-4 30 40-6 74-8 108-32 8 46-24 70-70 70h-54c-34 0-46-18-40-40z", "p") + line("M84 70l-28 8 26 10z", "k") + ring(112, 66, 5, "k")
        + line("M150 104c24 14 50 8 66-8", "nw") + line("M0 128c20-12 36-12 54 0s36 12 54 0 36-12 54 0 36 12 54 0 36-12 54 0 32 12 50 0", "n") + line("M166 130v22", "nx") + box(140, 150, 52, 36, "x", 3) + hook(196, 146, 46),
    "vacant-name": line("M20 158h280", "n fat") + box(32, 98, 58, 58, "p", 3) + box(98, 98, 58, 58, "p", 3) + box(232, 98, 58, 58, "p", 3) + line("M61 98v20M127 98v20M261 98v20", "nw")
        + line("M166 98h56v58h-56z", "n dash") + box(166, 26, 56, 52, "x", 3, ' transform="rotate(8 194 52)"') + hook(186, 0, 40) + line("M194 82v10m-6-5l6 7 6-7", "nx thin") + line("M40 170h42M106 170h42M240 170h42", "np") + line("M172 170h44", "n"),
    "rigged-assignment": box(40, 16, 128, 166, "w", 4) + line("M58 46h80M58 72h66M58 98h74M58 124h52", "np") + word(112, 168, "A+", "k", 30) + line("M138 124c40 0 28 50 62 40 18-6 16-26 24-36", "n dash")
        + ring(244, 146, 38, "x") + box(216, 100, 20, 16, "x", 2, ' transform="rotate(-28 226 108)"') + line("M200 84l-8-10M214 78v-14M228 84l10-10", "nx") + hook(262, 118, 46),
    # Pages: a stage front
    "pages-detour": box(22, 22, 176, 136, "w", 6) + box(22, 22, 176, 24, "p", 6) + ring(36, 34, 4, "g") + ring(50, 34, 4, "g") + ring(64, 34, 4, "g") + box(84, 78, 52, 80, "g", 2) + ring(126, 120, 3, "w")
        + line("M110 158c0 34 90 30 130 18s36-50 24-74", "nx fat") + line("M248 112l14-16 16 14", "nx fat") + box(216, 34, 86, 46, "x", 4) + word(228, 63, "detour", "g", 19) + hook(282, 78, 44),
    # Releases: boxes and a wash
    "link-laundering": box(52, 12, 150, 172, "w", 8) + line("M52 46h150", "n") + ring(76, 29, 7, "k") + ring(100, 29, 7, "p") + box(150, 22, 36, 14, "p", 3) + ring(127, 114, 56, "k") + ring(127, 114, 44, "g")
        + '<g transform="rotate(-30 127 114)">' + line("M98 104h22a10 10 0 0 1 0 20h-22a10 10 0 0 1 0-20zM134 104h22a10 10 0 0 1 0 20h-22a10 10 0 0 1 0-20z", "nw") + line("M118 114h18", "nw") + "</g>"
        + ring(214, 40, 8, "w") + ring(232, 22, 5, "w") + ring(236, 54, 11, "w") + box(222, 116, 76, 68, "x", 4) + line("M260 116v34", "nw dash") + word(240, 174, "ZIP", "w", 22) + hook(282, 82, 42),
    # Stars
    "star-stuffing": box(70, 92, 180, 96, "p", 6) + box(106, 92, 108, 10, "g", 4) + star(160, 84, 30, "w") + star(118, 56, 18, "w") + star(206, 52, 20, "w") + star(70, 34, 13, "w") + star(254, 30, 14, "w") + star(162, 26, 12, "w")
        + star(160, 146, 26, "g") + line("M80 40l24 18M244 36l-22 14", "nx dash") + hook(226, 130, 48),
    # Accounts: beds and badges
    "poisoned-proof": line("M132 20h56v44l58 100c6 14-2 24-14 24H88c-12 0-20-10-14-24l58-100z", "w") + line("M106 110h108l32 54c6 14-2 24-14 24H88c-12 0-20-10-14-24z", "x") + line("M124 20h72", "n fat") + ring(130, 140, 7, "w") + ring(160, 126, 4, "w") + ring(184, 146, 9, "w")
        + box(128, 72, 64, 26, "k", 3) + word(139, 91, "proof", "w", 18) + hook(148, 148, 38),
    "sleeper-accounts": "".join(box(18 + i * 100, 92, 86, 74, "p", 6) + box(26 + i * 100, 100, 70, 24, "w", 8) + ring(61 + i * 100, 102, 17, "k" if i < 2 else "x") + box(18 + i * 100, 124, 86, 42, "k" if i < 2 else "x", 4)
                                 + line(f"M{22 + i * 100} 166v16M{100 + i * 100} 166v16", "n") for i in range(3)) + word(70, 70, "z", "k", 26) + word(86, 50, "z", "k", 20) + word(170, 70, "z", "k", 26) + word(186, 50, "z", "k", 20)
        + ring(255, 100, 4, "w") + ring(268, 100, 4, "w") + hook(276, 42, 46) + line("M54 104h5m5 0h5M154 104h5m5 0h5", "nw thin"),
    # Forks
    "clone-flood": "".join(folder(14 + c * 62 + (r % 2) * 14, 12 + r * 40, "p" if (r, c) != (2, 2) else "x", 0.86) for r in range(4) for c in range(4) if r < 4)
        + line("M0 176c20-14 36-14 54 0s36 14 54 0 36-14 54 0 36 14 54 0 36-14 54 0 32 14 50 0v24H0z", "w") + hook(168, 98, 44),
    "leftover-forks": line("M160 42a56 56 0 1 0 .1 0z", "n dash") + line("M136 74l48 48M184 74l-48 48", "n") + table_fork(18, 44, "p") + table_fork(62, 44, "p") + table_fork(232, 44, "p") + table_fork(276, 44, "x") + hook(276, 138, 42),
    # Commits: one line of history
    "borrowed-byline": line("M70 196c0-70 40-84 90-84s90 14 90 84z", "k") + ring(160, 66, 40, "k") + line("M104 46h112M126 44c0-34 68-34 68 0z", "k fatk") + line("M138 66h12M170 66h12", "nx") + box(104, 128, 112, 54, "w", 6) + box(104, 128, 112, 20, "p", 6)
        + word(114, 143, "author", "g", 13) + word(116, 172, "trusted", "g", 20) + hook(206, 116, 44),
    "planted-task": line("M44 66h70l16 18h142v30H44z", "p") + line("M30 100h256l-16 74H46z", "w") + line("M160 100c0-30 0-40 2-54M162 60c-30 2-40-14-42-32 24 0 42 8 42 32zM162 48c4-24 22-32 44-32 0 22-14 36-44 32z", "x nx") + line("M0 186h320", "n")
        + hook(148, 112, 56) + word(56, 160, ".vscode", "g", 17),
    # Issues: voices
    "false-alarm": line("M160 28c44 0 54 36 56 74l16 30H88l16-30c2-38 12-74 56-74z", "p") + ring(160, 24, 9, "k") + line("M88 132h144", "n fat") + hook(146, 130, 54) + line("M66 56c-12 20-12 44 0 64M44 42c-20 30-20 62 0 92M254 56c12 20 12 44 0 64M276 42c20 30 20 62 0 92", "nx"),
    "helpful-stranger": line("M20 18h130a10 10 0 0 1 10 10v46a10 10 0 0 1-10 10H62l-22 20V84H20a10 10 0 0 1-10-10V28a10 10 0 0 1 10-10z", "w") + line("M30 40h106M30 60h70", "np") + line("M140 96h160a10 10 0 0 1 10 10v54a10 10 0 0 1-10 10h-16v22l-24-22H140a10 10 0 0 1-10-10v-54a10 10 0 0 1 10-10z", "x")
        + '<g transform="rotate(-24 196 133)">' + box(150, 120, 92, 28, "w", 14) + box(180, 120, 32, 28, "p") + ring(190, 129, 2.5, "k") + ring(202, 129, 2.5, "k") + ring(190, 140, 2.5, "k") + ring(202, 140, 2.5, "k") + "</g>" + hook(262, 62, 48),
    "stowaway-file": line("M20 132h280l-30 44H56z", "k") + box(60, 96, 46, 36, "p") + box(110, 96, 46, 36, "w") + box(160, 96, 46, 36, "p") + box(84, 58, 46, 36, "w") + box(134, 58, 46, 36, "x") + line("M144 58V34h20l8 8v16", "nx") + box(222, 66, 46, 66, "w") + ring(236, 84, 5, "k") + ring(254, 84, 5, "k") + box(232, 36, 16, 30, "k")
        + line("M0 182c20-10 36-10 54 0s36 10 54 0 36-10 54 0 36 10 54 0 36-10 54 0 32 10 50 0", "np") + hook(178, 46, 44),
    # Pull requests: a door that says pull
    "privileged-pull": box(96, 14, 128, 174, "p", 4) + box(108, 26, 104, 162, "w", 2) + box(122, 46, 76, 34, "k", 3) + word(135, 71, "PULL", "w", 24) + line("M196 100v36", "n fat") + hook(190, 108, 58) + line("M214 112h66c20 0 20 30 40 30", "nx")
        + ring(34, 90, 13, "n") + line("M47 90h34m-8 0v12m-12-12v9", "n") + ring(34, 138, 13, "n") + line("M47 138h34m-8 0v12m-12-12v9", "n") + line("M84 188h152", "n fat"),
    # Actions: work on a timer
    "commit-farming": grid() + ring(262, 44, 32, "x") + line("M262 24v20l14 10", "nw") + line("M14 196h292", "n") + hook(222, 22, 46),
    # Tags
    "moved-tag": line("M20 158h280", "n") + ring(70, 158, 14, "k") + ring(160, 158, 14, "k") + ring(250, 158, 14, "x") + line("M36 44h54l22 26-22 26H36z", "n dash") + line("M70 142v-44", "n dash") + line("M114 40c40-34 90-26 114 4", "nx") + line("M214 42l16 4 2-18", "nx")
        + line("M196 62h74l24 28-24 28h-74z", "x") + ring(276, 90, 6, "w") + word(212, 99, "v1", "w", 28) + line("M250 142v-22", "nx") + word(50, 77, "v1", "k", 20) + hook(268, 150, 44),
    # Names: a shop sign
    "reclaimed-name": line("M56 76h208v112H56z", "w") + line("M44 76l18-34h196l18 34z", "p") + box(80, 104, 62, 84, "g", 2) + box(162, 104, 82, 48, "g", 2) + person(203, 122, "x", 0.62) + line("M100 10v20M220 10v20", "n") + box(78, 6, 164, 40, "k", 4) + word(98, 34, "same name", "g", 26) + hook(126, 124, 46),
    # Apps and tokens: a locker
    "public-stash": box(36, 16, 128, 168, "k", 6) + box(48, 28, 104, 144, "w", 3) + line("M164 16l62 20v132l-62 16z", "p") + ring(84, 60, 12, "nx") + line("M96 60h40m-8 0v12m-12-12v9", "nx") + ring(84, 104, 12, "nx") + line("M96 104h40m-8 0v12m-12-12v9", "nx") + line("M60 134h80", "n") + word(64, 160, "tokens", "k", 20)
        + line("M238 76c14-18 40-18 54 0-14 18-40 18-54 0zM238 130c14-18 40-18 54 0-14 18-40 18-54 0z", "w") + ring(265, 76, 7, "k") + ring(265, 130, 7, "k") + hook(198, 82, 48),
    # Gists: a chalk mark on a post box
    "chalk-mark": line("M96 186V62c0-60 128-60 128 0v124z", "np") + line("M118 72h84", "n fat") + line("M96 92h128", "np") + line("M138 114l44 48M182 114l-44 48", "nx fat") + line("M110 186h100", "n") + line("M254 150l34-34", "nw fat") + line("M30 70c14-10 26-10 40 0M24 94c18-10 32-10 48 0", "nw dash") + hook(228, 52, 44),
}

# A threat on the Feeds page without a technique of its own: the GitHub feature whose colours it takes, and its drawing.
THREATS = {
    "gta-package-setup-pages": ("pages", box(30, 20, 190, 132, "w", 6) + box(30, 20, 190, 24, "p", 6) + ring(44, 32, 4, "g") + ring(58, 32, 4, "g") + ring(72, 32, 4, "g") + line("M50 66h110M50 84h84", "np")
        + box(50, 108, 150, 18, "g", 9) + box(50, 108, 112, 18, "p", 9) + line("M222 104c34 0 40 6 40 20m-10-8l10 12 10-12", "nx") + box(222, 134, 80, 54, "x", 4) + word(240, 170, "ZIP", "g", 24) + hook(286, 100, 44)),
    "fake-integrity-scan-pages": ("pages", box(40, 24, 120, 150, "w", 6) + line("M60 54h80M60 76h80M60 98h50", "np") + ring(184, 96, 54, "k") + ring(184, 96, 42, "g") + line("M164 96l14 16 28-32", "n fat") + line("M224 136l44 44", "n fat")
        + box(64, 120, 66, 44, "x", 4) + word(76, 150, "ZIP", "g", 20) + hook(116, 128, 42)),
    "fake-ai-plugin-clickfix": ("not-stated", box(24, 26, 150, 148, "w", 8) + box(44, 50, 110, 30, "p", 4) + line("M44 100h90M44 118h64", "np") + box(72, 134, 82, 28, "k", 6) + word(91, 154, "Copy", "w", 18) + line("M164 148c30 0 34-10 44-20", "nx dash")
        + box(208, 44, 88, 122, "k", 6) + box(218, 60, 68, 96, "w", 2) + box(234, 34, 36, 20, "p", 4) + box(226, 84, 52, 24, "x", 2) + word(232, 101, "&gt; ...", "w mono", 13) + hook(262, 96, 46)),
    "mcp-kit-packages-wallet-stealer": ("not-stated", box(26, 76, 120, 100, "p", 4) + line("M26 104h120", "nw") + box(72, 76, 28, 28, "w") + word(62, 152, "tool", "w", 24) + box(174, 76, 120, 100, "p", 4) + line("M174 104h120", "nw") + box(220, 76, 28, 28, "w")
        + word(198, 152, "tool-kit", "w", 20) + line("M156 126h8", "n") + box(206, 30, 54, 40, "x", 3) + line("M220 50h26", "nw") + hook(248, 34, 46)),
}
