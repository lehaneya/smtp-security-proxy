import { createDarkTheme, createLightTheme, type BrandVariants, type Theme } from '@fluentui/react-components';

/**
 * AL Security brand ramp (branding/README.md). 80 is the primary step (#0166C9, brand blue);
 * the dark end runs through the logo's navy (#01224F, #021841) and the light end through the
 * highlight blue (#0197FB). The in-between steps are interpolated.
 */
export const alSecurityBrand: BrandVariants = {
  10: '#010A1C',
  20: '#021234',
  30: '#021841',
  40: '#01224F',
  50: '#012D66',
  60: '#01397F',
  70: '#0152A6',
  80: '#0166C9',
  90: '#0176DD',
  100: '#0187EE',
  110: '#0197FB',
  120: '#3AAAFC',
  130: '#62BCFD',
  140: '#8CCEFD',
  150: '#B6E0FE',
  160: '#DDF0FF',
};

export const lightTheme: Theme = createLightTheme(alSecurityBrand);

export const darkTheme: Theme = {
  ...createDarkTheme(alSecurityBrand),
  // Fluent's dark theme uses lighter brand steps for text on dark backgrounds.
  colorBrandForeground1: alSecurityBrand[110],
  colorBrandForeground2: alSecurityBrand[120],
};
