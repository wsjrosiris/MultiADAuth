using System.Windows;
using System.Windows.Media;

namespace MultiAdAuth.Agent;

internal static class ThemePalette
{
    public static bool IsDark { get; private set; }

    public static void Apply(bool dark)
    {
        IsDark = dark;
        var res = Application.Current?.Resources;
        if (res is null)
            return;

        if (dark)
        {
            SetBrush(res, "AppBackgroundBrush", "#0B1120");
            SetBrush(res, "SidebarBackgroundBrush", "#111827");
            SetBrush(res, "HeaderBackgroundBrush", "#111827");
            SetBrush(res, "CardBackgroundBrush", "#162033");
            SetBrush(res, "SubtleSurfaceBrush", "#1E293B");
            SetBrush(res, "HoverSurfaceBrush", "#243247");
            SetBrush(res, "InputBackgroundBrush", "#0F172A");
            SetBrush(res, "BorderBrushSubtle", "#26334D");
            SetBrush(res, "BorderBrushStrong", "#3B4C6B");

            SetBrush(res, "TextPrimaryBrush", "#F8FAFC");
            SetBrush(res, "TextSecondaryBrush", "#CBD5E1");
            SetBrush(res, "TextMutedBrush", "#94A3B8");

            SetBrush(res, "AccentBrush", "#3B82F6");
            SetBrush(res, "AccentHoverBrush", "#60A5FA");
            SetBrush(res, "AccentPressedBrush", "#2563EB");
            SetBrush(res, "AccentSoftBrush", "#172554");
            SetBrush(res, "AccentTextBrush", "#93C5FD");

            SetBrush(res, "SuccessBgBrush", "#064E3B");
            SetBrush(res, "SuccessFgBrush", "#6EE7B7");
            SetBrush(res, "SuccessDotBrush", "#34D399");

            SetBrush(res, "WarningBgBrush", "#78350F");
            SetBrush(res, "WarningFgBrush", "#FCD34D");
            SetBrush(res, "WarningDotBrush", "#FBBF24");

            SetBrush(res, "DangerBgBrush", "#450A0A");
            SetBrush(res, "DangerFgBrush", "#FCA5A5");
            SetBrush(res, "DangerBorderBrush", "#7F1D1D");
        }
        else
        {
            SetBrush(res, "AppBackgroundBrush", "#F3F6FB");
            SetBrush(res, "SidebarBackgroundBrush", "#FFFFFF");
            SetBrush(res, "HeaderBackgroundBrush", "#FFFFFF");
            SetBrush(res, "CardBackgroundBrush", "#FFFFFF");
            SetBrush(res, "SubtleSurfaceBrush", "#F8FAFC");
            SetBrush(res, "HoverSurfaceBrush", "#EEF2F6");
            SetBrush(res, "InputBackgroundBrush", "#FFFFFF");
            SetBrush(res, "BorderBrushSubtle", "#E2E8F0");
            SetBrush(res, "BorderBrushStrong", "#CBD5E1");

            SetBrush(res, "TextPrimaryBrush", "#0F172A");
            SetBrush(res, "TextSecondaryBrush", "#475569");
            SetBrush(res, "TextMutedBrush", "#64748B");

            SetBrush(res, "AccentBrush", "#2563EB");
            SetBrush(res, "AccentHoverBrush", "#1D4ED8");
            SetBrush(res, "AccentPressedBrush", "#1E40AF");
            SetBrush(res, "AccentSoftBrush", "#EFF6FF");
            SetBrush(res, "AccentTextBrush", "#1D4ED8");

            SetBrush(res, "SuccessBgBrush", "#ECFDF5");
            SetBrush(res, "SuccessFgBrush", "#047857");
            SetBrush(res, "SuccessDotBrush", "#10B981");

            SetBrush(res, "WarningBgBrush", "#FFFBEB");
            SetBrush(res, "WarningFgBrush", "#B45309");
            SetBrush(res, "WarningDotBrush", "#F59E0B");

            SetBrush(res, "DangerBgBrush", "#FEF2F2");
            SetBrush(res, "DangerFgBrush", "#B91C1C");
            SetBrush(res, "DangerBorderBrush", "#FECACA");
        }
    }

    private static void SetBrush(ResourceDictionary res, string key, string hex)
    {
        var color = (Color)ColorConverter.ConvertFromString(hex);
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        res[key] = brush;
    }
}
