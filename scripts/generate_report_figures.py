from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "competition" / "report-assets"
FONT_REGULAR = r"C:\Windows\Fonts\msyh.ttc"
FONT_BOLD = r"C:\Windows\Fonts\msyhbd.ttc"

INK = "#202938"
MUTED = "#667085"
BORDER = "#AEB7C5"
BAND = "#F1F4F8"
BLUE = "#1D4F9A"
BLUE_BG = "#EAF2FF"
BLUE_BORDER = "#3B69AE"
ORANGE = "#D26A16"
ORANGE_BG = "#FFF7ED"
ORANGE_BORDER = "#D17622"
ARROW = "#8B96A8"


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(FONT_BOLD if bold else FONT_REGULAR, size)


def centered_text(
    draw: ImageDraw.ImageDraw,
    box: tuple[int, int, int, int],
    text: str,
    text_font: ImageFont.FreeTypeFont,
    fill: str = INK,
    spacing: int = 8,
) -> None:
    left, top, right, bottom = box
    bbox = draw.multiline_textbbox((0, 0), text, font=text_font, spacing=spacing, align="center")
    width = bbox[2] - bbox[0]
    height = bbox[3] - bbox[1]
    x = (left + right - width) / 2 - bbox[0]
    y = (top + bottom - height) / 2 - bbox[1]
    draw.multiline_text((x, y), text, font=text_font, fill=fill, spacing=spacing, align="center")


def box(
    draw: ImageDraw.ImageDraw,
    rect: tuple[int, int, int, int],
    text: str,
    *,
    fill: str,
    outline: str,
    size: int,
    bold: bool = False,
    color: str = INK,
    radius: int = 16,
    spacing: int = 6,
) -> None:
    draw.rounded_rectangle(rect, radius=radius, fill=fill, outline=outline, width=3)
    centered_text(draw, rect, text, font(size, bold), color, spacing)


def arrow(
    draw: ImageDraw.ImageDraw,
    start: tuple[float, float],
    end: tuple[float, float],
    *,
    color: str = ARROW,
    width: int = 4,
    head: int = 12,
) -> None:
    draw.line([start, end], fill=color, width=width)
    angle = math.atan2(end[1] - start[1], end[0] - start[0])
    left = (
        end[0] - head * math.cos(angle) + head * 0.52 * math.sin(angle),
        end[1] - head * math.sin(angle) - head * 0.52 * math.cos(angle),
    )
    right = (
        end[0] - head * math.cos(angle) - head * 0.52 * math.sin(angle),
        end[1] - head * math.sin(angle) + head * 0.52 * math.cos(angle),
    )
    draw.polygon([end, left, right], fill=color)


def poly_arrow(
    draw: ImageDraw.ImageDraw,
    points: list[tuple[float, float]],
    *,
    color: str = ARROW,
    width: int = 4,
    head: int = 12,
) -> None:
    for first, second in zip(points, points[1:-1]):
        draw.line([first, second], fill=color, width=width, joint="curve")
    arrow(draw, points[-2], points[-1], color=color, width=width, head=head)


def dashed_line(
    draw: ImageDraw.ImageDraw,
    start: tuple[float, float],
    end: tuple[float, float],
    *,
    color: str = ARROW,
    width: int = 3,
    dash: int = 12,
    gap: int = 8,
) -> None:
    dx = end[0] - start[0]
    dy = end[1] - start[1]
    length = math.hypot(dx, dy)
    if length == 0:
        return
    ux, uy = dx / length, dy / length
    distance = 0.0
    while distance < length:
        stop = min(distance + dash, length)
        draw.line(
            [
                (start[0] + ux * distance, start[1] + uy * distance),
                (start[0] + ux * stop, start[1] + uy * stop),
            ],
            fill=color,
            width=width,
        )
        distance += dash + gap


def build_architecture() -> None:
    width, height = 1724, 809
    image = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(image)

    rows = [
        ("交互层", 30, 175),
        ("控制面", 210, 355),
        ("编排面", 390, 535),
        ("执行面", 570, 715),
    ]
    for label, top, bottom in rows:
        draw.rounded_rectangle((205, top, 1690, bottom), radius=18, fill=BAND)
        centered_text(draw, (35, top, 193, bottom), label, font(34, True), BLUE)

    for y1, y2 in [(175, 210), (355, 390), (535, 570)]:
        arrow(draw, (950, y1), (950, y2), color=ARROW, width=5, head=14)

    box(
        draw,
        (510, 52, 1310, 153),
        "React 单页控制台  |  登录 · 任务配置 · 执行流 · 报告查看",
        fill="white",
        outline=BORDER,
        size=29,
    )

    control_boxes = [
        ((350, 232, 690, 333), "FastAPI 接口\nJWT · 任务校验"),
        ((715, 232, 1055, 333), "PostgreSQL\n业务数据 · 图检查点"),
        ((1080, 232, 1460, 333), "Redis\n队列 · 取消标记 · 事件"),
    ]
    for rect, text in control_boxes:
        box(draw, rect, text, fill="white", outline=BORDER, size=28)

    box(
        draw,
        (485, 412, 1290, 513),
        "Celery Worker + LangGraph 状态图\n20 节点 · 串行推进 · 条件回环 · 独立审核",
        fill="white",
        outline=BORDER,
        size=27,
    )

    engine_boxes = [
        ((350, 592, 640, 693), "CLI 工具组\n11 个适配器"),
        ((675, 592, 925, 693), "ZAP\nREST 服务"),
        ((960, 592, 1210, 693), "OpenVAS\nGMP 服务"),
        ((1245, 592, 1535, 693), "OAST\n回调验证"),
    ]
    for rect, text in engine_boxes:
        box(draw, rect, text, fill="white", outline=BORDER, size=27)

    centered_text(
        draw,
        (200, 738, 1700, 795),
        "控制面不持有扫描器权限；执行面不持有业务数据库写权限",
        font(27),
        MUTED,
    )
    image.save(OUT / "system-architecture.png", optimize=True)


def build_orchestration() -> None:
    width, height = 1625, 627
    image = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(image)

    top_items = ["授权门禁", "资产发现", "DNS 解析", "HTTP 探测", "端口扫描", "认证分析"]
    top_rects = []
    box_width = 208
    gap = 32
    start_x = 86
    for index, label in enumerate(top_items):
        left = start_x + index * (box_width + gap)
        rect = (left, 22, left + box_width, 106)
        top_rects.append(rect)
        box(
            draw,
            rect,
            label,
            fill="white",
            outline=BORDER,
            size=29,
            bold=True,
            radius=14,
        )
        if index < len(top_items) - 1:
            next_left = left + box_width + gap
            arrow(draw, (left + box_width + 2, 64), (next_left - 2, 64), width=4, head=11)

    last_center_x = (top_rects[-1][0] + top_rects[-1][2]) / 2
    poly_arrow(
        draw,
        [(last_center_x, 106), (last_center_x, 148), (184, 148), (184, 181)],
        width=4,
        head=12,
    )

    box(
        draw,
        (52, 184, 316, 322),
        "router\n条件路由",
        fill=BLUE_BG,
        outline=BLUE_BORDER,
        size=30,
        bold=True,
        radius=18,
    )
    box(
        draw,
        (555, 184, 1592, 322),
        "候选节点池（规则生成 → 可选模型）\n"
        "web_scan · nuclei_scan · js_secret_scan · api_fuzz\n"
        "k8s_audit · server_baseline · active_validation · host_vuln_scan",
        fill=ORANGE_BG,
        outline=ORANGE_BORDER,
        size=26,
        radius=18,
        spacing=8,
    )

    arrow(draw, (318, 242), (550, 242), color=ORANGE, width=4, head=13)
    centered_text(draw, (350, 200, 530, 236), "选择下一节点", font(22), ORANGE)
    arrow(draw, (552, 286), (320, 286), color=ORANGE, width=4, head=13)
    centered_text(draw, (350, 292, 530, 326), "执行后回到路由", font(22), ORANGE)

    bottom_boxes = [
        ((190, 398, 490, 526), "merge_and_score\n归一 · 去重 · 评分"),
        ((525, 398, 795, 526), "llm_summarize\n摘要（可降级）"),
        ((830, 398, 1110, 526), "reviewer\n独立审核（多 Agent）"),
        ((1145, 398, 1455, 526), "report\nHTML / JSON /\nMermaid / PNG"),
    ]
    for rect, text in bottom_boxes:
        size = 26 if text.startswith("report") else 27
        box(draw, rect, text, fill="white", outline=BORDER, size=size, radius=17)

    poly_arrow(
        draw,
        [(184, 324), (184, 362), (340, 362), (340, 394)],
        width=4,
        head=12,
    )
    for (first_rect, _), (second_rect, _) in zip(bottom_boxes, bottom_boxes[1:]):
        arrow(
            draw,
            (first_rect[2] + 3, 462),
            (second_rect[0] - 3, 462),
            width=4,
            head=11,
        )

    centered_text(
        draw,
        (80, 558, 1550, 612),
        "串行推进：同一时刻只运行一个扫描节点；每次执行结束回到 router；多 Agent 策略由 reviewer 独立复核，不修改原始 Finding",
        font(23),
        MUTED,
    )
    image.save(OUT / "orchestration-flow.png", optimize=True)


def build_routing() -> None:
    width, height = 1724, 637
    image = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(image)

    box(
        draw,
        (35, 126, 520, 462),
        "① 确定性候选生成\n\n"
        "有 HTTP 端点 → Web / 模板\n"
        "有 OpenAPI → 契约检查\n"
        "有 JS 资源 → 密钥检查\n"
        "有 6443 → K8s 基线\n"
        "mode=full → 主机扫描",
        fill=BLUE_BG,
        outline=BLUE_BORDER,
        size=26,
        radius=18,
        spacing=10,
    )
    box(
        draw,
        (602, 126, 1168, 462),
        "② 模型（可选）\n\n"
        "输入：节点状态、Finding、错误\n"
        "工具注册表、压缩经验摘要\n"
        "输出：候选节点名或 finish\n"
        "不得生成命令、不得增加目标\n"
        "不得调用候选之外的节点",
        fill=BAND,
        outline=BORDER,
        size=25,
        radius=18,
        spacing=10,
    )
    box(
        draw,
        (1250, 126, 1690, 462),
        "③ 校验与回退\n\n"
        "非法节点 / 超时 / 格式错误\n\n"
        "↓\n\n"
        "回退固定安全顺序\n"
        "降级不阻塞扫描与报告",
        fill=BAND,
        outline=BORDER,
        size=26,
        radius=18,
        spacing=10,
    )

    arrow(draw, (523, 294), (598, 294), width=4, head=14)
    arrow(draw, (1171, 294), (1246, 294), width=4, head=14)

    dashed_line(draw, (278, 465), (278, 532))
    dashed_line(draw, (278, 532), (1480, 532))
    arrow(draw, (1480, 532), (1480, 466), width=4, head=13)

    centered_text(
        draw,
        (70, 562, 1654, 615),
        "未配置模型：跳过②，直接按固定安全顺序执行；多 Agent 审核由收尾段的 reviewer 节点独立执行",
        font(25),
        MUTED,
    )
    image.save(OUT / "bounded-ai-routing.png", optimize=True)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    build_architecture()
    build_orchestration()
    build_routing()
    print(f"Generated report diagrams in {OUT}")


if __name__ == "__main__":
    main()
