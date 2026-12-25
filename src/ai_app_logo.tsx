//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//

import { PuzzlePieceIcon } from "@heroicons/react/24/outline";
import { app_logo } from "@/lib/ai_apps";

export function AiAppLogo({ name, size = 24 }: { name: string; size?: number }) {
  const logo = app_logo(name);
  const box = { height: size, width: size };
  if (!logo) return <PuzzlePieceIcon aria-hidden="true" className="flex-shrink-0 text-txt-muted" style={box} />;
  if (!logo.one_color) return <img alt="" className="flex-shrink-0 object-contain" draggable={false} src={logo.src} style={box} />;
  const mask = `url("${logo.src}") center / contain no-repeat`;
  return <span aria-hidden="true" className="flex-shrink-0 bg-txt-primary" style={{ ...box, mask, WebkitMask: mask }} />;
}
