-- drawlib.lua — UNC-compatible Drawing library using Roblox GUI elements.
-- drop into %LOCALAPPDATA%\mist\bin\drawlib.lua

local Players    = game:GetService("Players")
local RunService = game:GetService("RunService")
local CoreGui    = game:GetService("CoreGui")

local drawingUI = Instance.new("ScreenGui")
drawingUI.Name            = "DrawingLib"
drawingUI.IgnoreGuiInset  = true
drawingUI.DisplayOrder    = 2147483647
drawingUI.ZIndexBehavior  = Enum.ZIndexBehavior.Global
drawingUI.ResetOnSpawn    = false
pcall(function() drawingUI.Parent = CoreGui end)
if not drawingUI.Parent then
    drawingUI.Parent = Players.LocalPlayer:WaitForChild("PlayerGui")
end

local drawingIndex   = 0
local drawingObjects = {}

local function nextZIndex()
    drawingIndex = drawingIndex + 1
    return drawingIndex
end

local function c3(r, g, b)
    if typeof(r) == "Color3" then return r end
    return Color3.fromRGB(r or 255, g or 255, b or 255)
end

-- base metatable shared by all types
local DrawingObject = {}
DrawingObject.__index = DrawingObject

function DrawingObject:Remove()
    if self.__removed then return end
    self.__removed = true
    if self.__inst then
        self.__inst:Destroy()
        self.__inst = nil
    end
    drawingObjects[self.__id] = nil
end
DrawingObject.Destroy = DrawingObject.Remove

function DrawingObject:IsA(t) return self.__type == t end

-- ============================================================
-- Line
-- ============================================================
local function createLine()
    local obj = setmetatable({
        __type = "Line",
        __id   = nextZIndex(),
        From        = Vector2.new(0, 0),
        To          = Vector2.new(0, 0),
        Color       = Color3.new(1, 1, 1),
        Thickness   = 1,
        Transparency = 0,
        Visible     = false,
        ZIndex      = drawingIndex,
    }, DrawingObject)

    local frame = Instance.new("Frame")
    frame.Name            = "DL_" .. obj.__id
    frame.AnchorPoint     = Vector2.new(0.5, 0.5)
    frame.BorderSizePixel = 0
    frame.BackgroundColor3 = obj.Color
    frame.Visible         = false
    frame.Parent          = drawingUI
    obj.__inst = frame

    local mt = getmetatable(obj)
    local oldIndex    = mt.__index
    local oldNewIndex = mt.__newindex

    mt.__newindex = function(self, k, v)
        rawset(self, k, v)
        if not self.__inst then return end
        if k == "From" or k == "To" then
            local from = rawget(self, "From")
            local to   = rawget(self, "To")
            local mid  = (from + to) / 2
            local diff = to - from
            local len  = diff.Magnitude
            local ang  = math.atan2(diff.Y, diff.X)
            self.__inst.Position = UDim2.fromOffset(mid.X, mid.Y)
            self.__inst.Size     = UDim2.fromOffset(len, rawget(self, "Thickness") or 1)
            self.__inst.Rotation = math.deg(ang)
        elseif k == "Thickness" then
            local from = rawget(self, "From")
            local to   = rawget(self, "To")
            local len  = (to - from).Magnitude
            self.__inst.Size = UDim2.fromOffset(len, v)
        elseif k == "Color" then
            self.__inst.BackgroundColor3 = c3(v)
        elseif k == "Transparency" then
            self.__inst.BackgroundTransparency = v
        elseif k == "Visible" then
            self.__inst.Visible = v
        elseif k == "ZIndex" then
            self.__inst.ZIndex = v
        end
    end

    drawingObjects[obj.__id] = obj
    return obj
end

-- ============================================================
-- Circle
-- ============================================================
local function createCircle()
    local obj = setmetatable({
        __type = "Circle",
        __id   = nextZIndex(),
        Position     = Vector2.new(0, 0),
        Radius       = 50,
        Color        = Color3.new(1, 1, 1),
        Thickness    = 1,
        Filled       = false,
        NumSides     = 64,
        Transparency = 0,
        Visible      = false,
        ZIndex       = drawingIndex,
    }, DrawingObject)

    local frame = Instance.new("Frame")
    frame.Name            = "DC_" .. obj.__id
    frame.AnchorPoint     = Vector2.new(0.5, 0.5)
    frame.BorderSizePixel = 0
    frame.BackgroundColor3 = obj.Color
    frame.Visible         = false
    frame.Parent          = drawingUI

    local corner = Instance.new("UICorner")
    corner.CornerRadius = UDim.new(1, 0)
    corner.Parent = frame

    local stroke = Instance.new("UIStroke")
    stroke.Color     = obj.Color
    stroke.Thickness = obj.Thickness
    stroke.Parent    = frame
    stroke.Enabled   = true

    obj.__inst   = frame
    obj.__stroke = stroke

    local mt = getmetatable(obj)
    mt.__newindex = function(self, k, v)
        rawset(self, k, v)
        if not self.__inst then return end
        if k == "Position" then
            self.__inst.Position = UDim2.fromOffset(v.X, v.Y)
        elseif k == "Radius" then
            self.__inst.Size = UDim2.fromOffset(v * 2, v * 2)
        elseif k == "Color" then
            local c = c3(v)
            if rawget(self, "Filled") then
                self.__inst.BackgroundColor3 = c
            end
            self.__stroke.Color = c
        elseif k == "Thickness" then
            self.__stroke.Thickness = v
        elseif k == "Filled" then
            self.__inst.BackgroundTransparency = v and rawget(self, "Transparency") or 1
            self.__stroke.Enabled = not v
        elseif k == "Transparency" then
            if rawget(self, "Filled") then
                self.__inst.BackgroundTransparency = v
            end
            self.__stroke.Transparency = v
        elseif k == "Visible" then
            self.__inst.Visible = v
        elseif k == "ZIndex" then
            self.__inst.ZIndex = v
        end
    end

    frame.BackgroundTransparency = 1
    frame.Size = UDim2.fromOffset(100, 100)
    drawingObjects[obj.__id] = obj
    return obj
end

-- ============================================================
-- Square
-- ============================================================
local function createSquare()
    local obj = setmetatable({
        __type = "Square",
        __id   = nextZIndex(),
        Position     = Vector2.new(0, 0),
        Size         = Vector2.new(100, 100),
        Color        = Color3.new(1, 1, 1),
        Thickness    = 1,
        Filled       = false,
        Transparency = 0,
        Visible      = false,
        ZIndex       = drawingIndex,
    }, DrawingObject)

    local frame = Instance.new("Frame")
    frame.Name            = "DS_" .. obj.__id
    frame.AnchorPoint     = Vector2.new(0, 0)
    frame.BorderSizePixel = 0
    frame.BackgroundColor3 = obj.Color
    frame.Visible         = false
    frame.Parent          = drawingUI

    local stroke = Instance.new("UIStroke")
    stroke.Color     = obj.Color
    stroke.Thickness = obj.Thickness
    stroke.Parent    = frame

    obj.__inst   = frame
    obj.__stroke = stroke

    local mt = getmetatable(obj)
    mt.__newindex = function(self, k, v)
        rawset(self, k, v)
        if not self.__inst then return end
        if k == "Position" then
            self.__inst.Position = UDim2.fromOffset(v.X, v.Y)
        elseif k == "Size" then
            self.__inst.Size = UDim2.fromOffset(v.X, v.Y)
        elseif k == "Color" then
            local c = c3(v)
            if rawget(self, "Filled") then
                self.__inst.BackgroundColor3 = c
            end
            self.__stroke.Color = c
        elseif k == "Thickness" then
            self.__stroke.Thickness = v
        elseif k == "Filled" then
            self.__inst.BackgroundTransparency = v and rawget(self, "Transparency") or 1
            self.__stroke.Enabled = not v
        elseif k == "Transparency" then
            if rawget(self, "Filled") then
                self.__inst.BackgroundTransparency = v
            end
            self.__stroke.Transparency = v
        elseif k == "Visible" then
            self.__inst.Visible = v
        elseif k == "ZIndex" then
            self.__inst.ZIndex = v
        end
    end

    frame.BackgroundTransparency = 1
    frame.Size = UDim2.fromOffset(100, 100)
    drawingObjects[obj.__id] = obj
    return obj
end

-- ============================================================
-- Text
-- ============================================================
local function createText()
    local obj = setmetatable({
        __type = "Text",
        __id   = nextZIndex(),
        Text         = "",
        Position     = Vector2.new(0, 0),
        Color        = Color3.new(1, 1, 1),
        Size         = 16,
        Center       = false,
        Outline      = false,
        OutlineColor = Color3.new(0, 0, 0),
        Font         = 2,
        Transparency = 0,
        Visible      = false,
        ZIndex       = drawingIndex,
    }, DrawingObject)

    local label = Instance.new("TextLabel")
    label.Name                 = "DT_" .. obj.__id
    label.BackgroundTransparency = 1
    label.TextColor3           = obj.Color
    label.TextSize             = obj.Size
    label.Font                 = Enum.Font.SourceSans
    label.TextXAlignment       = Enum.TextXAlignment.Left
    label.TextYAlignment       = Enum.TextYAlignment.Top
    label.RichText             = false
    label.Visible              = false
    label.Parent               = drawingUI

    local stroke = Instance.new("UIStroke")
    stroke.Color     = obj.OutlineColor
    stroke.Thickness = 1
    stroke.Enabled   = false
    stroke.Parent    = label

    obj.__inst   = label
    obj.__stroke = stroke

    local fonts = {
        [0] = Enum.Font.Roboto,
        [1] = Enum.Font.Legacy,
        [2] = Enum.Font.SourceSans,
        [3] = Enum.Font.SourceSansBold,
        [4] = Enum.Font.RobotoMono,
    }

    local mt = getmetatable(obj)
    mt.__newindex = function(self, k, v)
        rawset(self, k, v)
        if not self.__inst then return end
        if k == "Text" then
            self.__inst.Text = v
            self.__inst.Size = UDim2.new(0, self.__inst.TextBounds.X + 2, 0, self.__inst.TextBounds.Y + 2)
        elseif k == "Position" then
            self.__inst.Position = UDim2.fromOffset(v.X, v.Y)
        elseif k == "Color" then
            self.__inst.TextColor3 = c3(v)
        elseif k == "Size" then
            self.__inst.TextSize = v
        elseif k == "Center" then
            self.__inst.TextXAlignment = v and Enum.TextXAlignment.Center or Enum.TextXAlignment.Left
        elseif k == "Outline" then
            self.__stroke.Enabled = v
        elseif k == "OutlineColor" then
            self.__stroke.Color = c3(v)
        elseif k == "Font" then
            self.__inst.Font = fonts[v] or Enum.Font.SourceSans
        elseif k == "Transparency" then
            self.__inst.TextTransparency = v
        elseif k == "Visible" then
            self.__inst.Visible = v
        elseif k == "ZIndex" then
            self.__inst.ZIndex = v
        end
    end

    obj.TextBounds = label.TextBounds
    drawingObjects[obj.__id] = obj
    return obj
end

-- ============================================================
-- Image
-- ============================================================
local function createImage()
    local obj = setmetatable({
        __type = "Image",
        __id   = nextZIndex(),
        Data         = "",
        Position     = Vector2.new(0, 0),
        Size         = Vector2.new(100, 100),
        Color        = Color3.new(1, 1, 1),
        Transparency = 0,
        Rounding     = 0,
        Visible      = false,
        ZIndex       = drawingIndex,
    }, DrawingObject)

    local img = Instance.new("ImageLabel")
    img.Name                   = "DI_" .. obj.__id
    img.BackgroundTransparency = 1
    img.ScaleType              = Enum.ScaleType.Stretch
    img.Visible                = false
    img.Parent                 = drawingUI

    obj.__inst = img

    local mt = getmetatable(obj)
    mt.__newindex = function(self, k, v)
        rawset(self, k, v)
        if not self.__inst then return end
        if k == "Data" then
            -- not supported in GUI-based drawing
        elseif k == "Position" then
            self.__inst.Position = UDim2.fromOffset(v.X, v.Y)
        elseif k == "Size" then
            self.__inst.Size = UDim2.fromOffset(v.X, v.Y)
        elseif k == "Color" then
            self.__inst.ImageColor3 = c3(v)
        elseif k == "Transparency" then
            self.__inst.ImageTransparency = v
        elseif k == "Visible" then
            self.__inst.Visible = v
        elseif k == "ZIndex" then
            self.__inst.ZIndex = v
        end
    end

    drawingObjects[obj.__id] = obj
    return obj
end

-- ============================================================
-- Triangle
-- ============================================================
local function createTriangle()
    local obj = setmetatable({
        __type = "Triangle",
        __id   = nextZIndex(),
        PointA       = Vector2.new(0, 0),
        PointB       = Vector2.new(0, 0),
        PointC       = Vector2.new(0, 0),
        Color        = Color3.new(1, 1, 1),
        Thickness    = 1,
        Filled       = false,
        Transparency = 0,
        Visible      = false,
        ZIndex       = drawingIndex,
    }, DrawingObject)

    local folder = Instance.new("Folder")
    folder.Name   = "DTR_" .. obj.__id
    folder.Parent = drawingUI
    obj.__inst = folder

    local lines = {}
    for i = 1, 3 do
        local f = Instance.new("Frame")
        f.Name            = "edge" .. i
        f.AnchorPoint     = Vector2.new(0.5, 0.5)
        f.BorderSizePixel = 0
        f.BackgroundColor3 = obj.Color
        f.Visible         = false
        f.Parent          = folder
        lines[i] = f
    end
    obj.__lines = lines

    local function updateEdges(self)
        if not self.__inst then return end
        local pts = {rawget(self,"PointA"), rawget(self,"PointB"), rawget(self,"PointC")}
        local pairs = {{1,2},{2,3},{3,1}}
        for idx, pair in ipairs(pairs) do
            local a, b = pts[pair[1]], pts[pair[2]]
            local mid  = (a + b) / 2
            local diff = b - a
            local len  = diff.Magnitude
            local ang  = math.atan2(diff.Y, diff.X)
            lines[idx].Position = UDim2.fromOffset(mid.X, mid.Y)
            lines[idx].Size     = UDim2.fromOffset(len, rawget(self,"Thickness") or 1)
            lines[idx].Rotation = math.deg(ang)
        end
    end

    local mt = getmetatable(obj)
    mt.__newindex = function(self, k, v)
        rawset(self, k, v)
        if not self.__inst then return end
        if k == "PointA" or k == "PointB" or k == "PointC" or k == "Thickness" then
            updateEdges(self)
        elseif k == "Color" then
            local c = c3(v)
            for _, l in ipairs(lines) do l.BackgroundColor3 = c end
        elseif k == "Transparency" then
            for _, l in ipairs(lines) do l.BackgroundTransparency = v end
        elseif k == "Visible" then
            for _, l in ipairs(lines) do l.Visible = v end
        elseif k == "ZIndex" then
            for _, l in ipairs(lines) do l.ZIndex = v end
        end
    end

    drawingObjects[obj.__id] = obj
    return obj
end

-- ============================================================
-- Quad
-- ============================================================
local function createQuad()
    local obj = setmetatable({
        __type = "Quad",
        __id   = nextZIndex(),
        PointA       = Vector2.new(0, 0),
        PointB       = Vector2.new(0, 0),
        PointC       = Vector2.new(0, 0),
        PointD       = Vector2.new(0, 0),
        Color        = Color3.new(1, 1, 1),
        Thickness    = 1,
        Filled       = false,
        Transparency = 0,
        Visible      = false,
        ZIndex       = drawingIndex,
    }, DrawingObject)

    local folder = Instance.new("Folder")
    folder.Name   = "DQ_" .. obj.__id
    folder.Parent = drawingUI
    obj.__inst = folder

    local lines = {}
    for i = 1, 4 do
        local f = Instance.new("Frame")
        f.Name            = "edge" .. i
        f.AnchorPoint     = Vector2.new(0.5, 0.5)
        f.BorderSizePixel = 0
        f.BackgroundColor3 = obj.Color
        f.Visible         = false
        f.Parent          = folder
        lines[i] = f
    end
    obj.__lines = lines

    local function updateEdges(self)
        if not self.__inst then return end
        local pts = {rawget(self,"PointA"), rawget(self,"PointB"), rawget(self,"PointC"), rawget(self,"PointD")}
        local pairs = {{1,2},{2,3},{3,4},{4,1}}
        for idx, pair in ipairs(pairs) do
            local a, b = pts[pair[1]], pts[pair[2]]
            local mid  = (a + b) / 2
            local diff = b - a
            local len  = diff.Magnitude
            local ang  = math.atan2(diff.Y, diff.X)
            lines[idx].Position = UDim2.fromOffset(mid.X, mid.Y)
            lines[idx].Size     = UDim2.fromOffset(len, rawget(self,"Thickness") or 1)
            lines[idx].Rotation = math.deg(ang)
        end
    end

    local mt = getmetatable(obj)
    mt.__newindex = function(self, k, v)
        rawset(self, k, v)
        if not self.__inst then return end
        if k == "PointA" or k == "PointB" or k == "PointC" or k == "PointD" or k == "Thickness" then
            updateEdges(self)
        elseif k == "Color" then
            local c = c3(v)
            for _, l in ipairs(lines) do l.BackgroundColor3 = c end
        elseif k == "Transparency" then
            for _, l in ipairs(lines) do l.BackgroundTransparency = v end
        elseif k == "Visible" then
            for _, l in ipairs(lines) do l.Visible = v end
        elseif k == "ZIndex" then
            for _, l in ipairs(lines) do l.ZIndex = v end
        end
    end

    drawingObjects[obj.__id] = obj
    return obj
end

-- ============================================================
-- Drawing namespace
-- ============================================================
local constructors = {
    Line     = createLine,
    Circle   = createCircle,
    Square   = createSquare,
    Text     = createText,
    Image    = createImage,
    Triangle = createTriangle,
    Quad     = createQuad,
}

local Drawing = {}
Drawing.Fonts = {
    UI      = 0,
    System  = 1,
    Plex    = 2,
    Monospace = 3,
}

function Drawing.new(typeName)
    local ctor = constructors[typeName]
    if not ctor then
        error("Invalid drawing type: " .. tostring(typeName), 2)
    end
    return ctor()
end

-- globals
getgenv().Drawing = Drawing

getgenv().cleardrawcache = function()
    for id, obj in pairs(drawingObjects) do
        obj:Remove()
    end
    drawingObjects = {}
end

getgenv().isrenderobj = function(obj)
    return type(obj) == "table" and obj.__type ~= nil and obj.__inst ~= nil
end

getgenv().getrenderproperty = function(obj, prop)
    if not isrenderobj(obj) then
        error("Expected a Drawing object", 2)
    end
    return rawget(obj, prop)
end

getgenv().setrenderproperty = function(obj, prop, value)
    if not isrenderobj(obj) then
        error("Expected a Drawing object", 2)
    end
    obj[prop] = value
end
