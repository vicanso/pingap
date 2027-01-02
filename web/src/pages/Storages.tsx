import { LoadingPage } from "@/components/loading";
import useBasicState from "@/states/basic";
import useConfigState, { Storage } from "@/states/config";
import { ExForm, ExFormItem } from "@/components/ex-form";
import { newZodNumber } from "@/helpers/util";
import { z } from "zod";
import { useI18n } from "@/i18n";
import { ExFormItemCategory, newStringOptions } from "@/constants";
import {
  getDeleteBlockers,
  getStorageReferencingEntities,
} from "@/helpers/config-relations";
import { Link, useSearchParams } from "react-router-dom";
import { useShallow } from "zustand/react/shallow";
import History from "@/pages/History";
import { EntityBadge } from "@/components/config-entity-badge";
import { PageShell } from "@/components/page-shell";
import { ConfigEntityList, EntityText } from "@/components/config-entity-list";
import { ConfigEntitySummary } from "@/components/config-entity-summary";
import { STORAGES } from "@/routers";

function getStorageConfig(name: string, storages?: Record<string, Storage>) {
  if (!storages) {
    return {} as Storage;
  }
  return (storages[name] || {}) as Storage;
}

export default function Storages() {
  const storageI18n = useI18n("storage");
  const i18n = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();
  const [config, initialized, update, remove, version] = useConfigState(
    useShallow((state) => [
      state.data,
      state.initialized,
      state.update,
      state.remove,
      state.version,
    ]),
  );
  const basicInitialized = useBasicState((state) => state.initialized);

  const newStorage = "*";
  const storages = Object.keys(config.storages || {});
  storages.sort();

  // No `name` in the url means the category overview, `*` means the create form.
  const currentStorage = searchParams.get("name") || "";

  if (!initialized || !basicInitialized) {
    return <LoadingPage />;
  }

  if (!currentStorage) {
    const values = config.storages || {};
    const hasRemark = storages.some((name) => Boolean(values[name]?.remark));
    return (
      <ConfigEntityList<Storage>
        title={storageI18n("title")}
        summary={storageI18n("summary", { count: storages.length })}
        nameLabel={storageI18n("name")}
        addLabel={storageI18n("add")}
        emptyText={storageI18n("empty")}
        basePath={STORAGES}
        newValue={newStorage}
        names={storages}
        values={values}
        columns={[
          {
            key: "category",
            label: storageI18n("category"),
            render: (value) => <EntityText value={value?.category} />,
          },
          ...(hasRemark
            ? [
                {
                  key: "remark",
                  label: storageI18n("remark"),
                  render: (value: Storage | undefined) => (
                    <EntityText value={value?.remark} />
                  ),
                },
              ]
            : []),
        ]}
      />
    );
  }

  const handleSelectStorage = (name: string) => {
    const wasCreate = currentStorage === newStorage;
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("name", name);
        return next;
      },
      wasCreate ? { replace: true } : undefined,
    );
  };

  const backToList = () => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete("name");
        return next;
      },
      { replace: true },
    );
  };

  const storageConfig = getStorageConfig(currentStorage, config.storages);

  const items: ExFormItem[] = [
    {
      name: "category",
      label: storageI18n("category"),
      placeholder: storageI18n("categoryPlaceholder"),
      defaultValue: storageConfig.category || "config",
      category: ExFormItemCategory.SELECT,
      span: 2,
      options: newStringOptions(["config", "secret", "plugin_preset"], true),
    },
    {
      name: "secret",
      label: storageI18n("secret"),
      placeholder: storageI18n("secretPlaceholder"),
      defaultValue: storageConfig.secret,
      category: ExFormItemCategory.PASSWORD,
      notTrim: true,
      span: 2,
    },
    {
      name: "created_at",
      label: storageI18n("createdAt"),
      placeholder: storageI18n("createdAtPlaceholder"),
      tips: storageI18n("createdAtTips"),
      defaultValue: storageConfig.created_at,
      category: ExFormItemCategory.NUMBER,
      span: 2,
    },
    {
      name: "value",
      label: storageI18n("value"),
      placeholder: "",
      defaultValue: storageConfig.value,
      rows: 5,
      span: 6,
      notTrim: true,
      category: ExFormItemCategory.TEXTAREA,
    },
    {
      name: "remark",
      label: storageI18n("remark"),
      placeholder: "",
      defaultValue: storageConfig.remark,
      span: 6,
      category: ExFormItemCategory.TEXTAREA,
    },
  ];
  if (currentStorage === newStorage) {
    items.unshift({
      name: "name",
      label: storageI18n("name"),
      placeholder: storageI18n("namePlaceholder"),
      defaultValue: "",
      span: 6,
      category: ExFormItemCategory.TEXT,
    });
  }

  const schema = z
    .object({
      ...(currentStorage === newStorage
        ? {
            name: z
              .string()
              .trim()
              .min(1, {
                error: () =>
                  i18n("nameRequired", { defaultValue: "Name is required" }),
              }),
          }
        : {}),
      category: z.enum(["config", "secret", "plugin_preset"], {
        error: () => i18n("validation.required"),
      }),
      created_at: newZodNumber().optional(),
      value: z.string().optional(),
    })
    .superRefine((val, ctx) => {
      if (val.category === "plugin_preset") {
        const raw = (val.value || "").trim();
        if (!raw) {
          ctx.addIssue({
            code: "custom",
            path: ["value"],
            message: storageI18n("pluginPresetJsonRequired"),
          });
          return;
        }
        try {
          const parsed = JSON.parse(raw);
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            ctx.addIssue({
              code: "custom",
              path: ["value"],
              message: storageI18n("pluginPresetJsonObject"),
            });
          }
        } catch {
          ctx.addIssue({
            code: "custom",
            path: ["value"],
            message: storageI18n("invalidJsonSyntax"),
          });
        }
      }
    });

  const onRemove = async () => {
    return remove("storage", currentStorage).then(() => {
      backToList();
    });
  };

  const referencingEntities =
    currentStorage !== newStorage
      ? getStorageReferencingEntities(config, currentStorage)
      : [];
  const deleteBlockers =
    currentStorage !== newStorage
      ? getDeleteBlockers(config, "storage", currentStorage)
      : [];

  return (
    <PageShell
      title={storageI18n("title")}
      description={storageI18n("description")}
      width="narrow"
      backTo={STORAGES}
      backLabel={i18n("backToList")}
      badge={
        <EntityBadge
          name={currentStorage}
          isNew={currentStorage === newStorage}
        />
      }
      actions={
        currentStorage !== newStorage ? (
          <History
            category="storage"
            name={currentStorage}
            onRestore={async (data) => {
              await update("storage", currentStorage, data);
            }}
          />
        ) : undefined
      }
    >
      {currentStorage !== newStorage && (
        <ConfigEntitySummary
          fields={[
            {
              label: storageI18n("category"),
              value: storageConfig.category || "—",
            },
            {
              label: storageI18n("secret"),
              value: storageConfig.secret ? "••••••" : "—",
            },
            ...(referencingEntities.length > 0
              ? [
                  {
                    label: storageI18n("referencedBy"),
                    value: (
                      <span className="inline-flex flex-wrap justify-end gap-1">
                        {referencingEntities.map((ref) => (
                          <Link
                            key={`${ref.category}:${ref.name}`}
                            to={ref.to}
                            className="machine rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-primary hover:underline"
                          >
                            {ref.category}:{ref.name}
                          </Link>
                        ))}
                      </span>
                    ),
                  },
                ]
              : []),
          ]}
        />
      )}
      <ExForm
        category="storage"
        key={`${currentStorage}-${version}`}
        items={items}
        schema={schema}
        deleteBlockers={deleteBlockers}
        onRemove={currentStorage === newStorage ? undefined : onRemove}
        onSave={async (value) => {
          const isCreate = currentStorage === newStorage;
          const name = isCreate
            ? String(value["name"] || "").trim()
            : currentStorage;
          // The form only carries the fields it shows, and the server replaces
          // the whole entry with what it receives. Start from the loaded entry
          // so fields the form has no item for survive a save.
          const data: Record<string, unknown> = {
            ...(config.storages || {})[currentStorage],
            ...value,
          };
          if (isCreate) {
            delete data.name;
          }
          if (typeof data.secret === "string" && data.secret === "") {
            delete data.secret;
          }
          if (typeof data.remark === "string" && data.remark.trim() === "") {
            delete data.remark;
          }
          if (data.value == null) {
            data.value = "";
          }
          await update("storage", name, data);
          handleSelectStorage(name);
        }}
      />
    </PageShell>
  );
}
