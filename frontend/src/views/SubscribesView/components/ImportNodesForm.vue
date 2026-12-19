<script setup lang="ts">
import { ref, computed, inject, h } from 'vue'
import { useI18n } from 'vue-i18n'

import { ClipboardGetText } from '@/bridge'
import { useSubscribesStore } from '@/stores'
import { message, parseProxiesInput } from '@/utils'

import Button from '@/components/Button/index.vue'

const { t } = useI18n()
const subscribeStore = useSubscribesStore()

const handleCancel = inject('cancel') as any
const handleSubmit = inject('submit') as any

const manualSubscribes = computed(() =>
  subscribeStore.subscribes.filter((s) => s.type === 'Manual'),
)

const mode = ref<'existing' | 'new'>(manualSubscribes.value.length > 0 ? 'existing' : 'existing')
const targetSubId = ref<string>(manualSubscribes.value[0]?.id || '')
const newSubName = ref<string>(t('subscribes.importDefaultSubName'))
const rawInput = ref('')
const loading = ref(false)

const detectedProxies = computed(() => parseProxiesInput(rawInput.value))

const targetSubOptions = computed(() =>
  manualSubscribes.value.map((s) => ({
    label: `${s.name} (${s.proxies.length})`,
    value: s.id,
  })),
)

const handlePasteClipboard = async () => {
  try {
    const text = await ClipboardGetText()
    if (text) {
      rawInput.value = rawInput.value ? `${rawInput.value}\n${text}` : text
    }
  } catch (error: any) {
    message.error(error?.message || error)
  }
}

const canSave = computed(() => {
  if (detectedProxies.value.length === 0) return false
  if (mode.value === 'new' && !newSubName.value.trim()) return false
  return true
})

const handleSave = async () => {
  if (detectedProxies.value.length === 0) {
    message.error('subscribes.importNoValidNodes')
    return
  }

  loading.value = true
  try {
    const options =
      mode.value === 'new'
        ? { newSubscribeName: newSubName.value.trim() }
        : targetSubId.value
          ? { targetSubscribeId: targetSubId.value }
          : { newSubscribeName: t('subscribes.importDefaultSubName') }

    const { subscribe, addedCount } = await subscribeStore.importNodes(rawInput.value, options)
    message.success(
      t('subscribes.importSuccess', {
        count: addedCount,
        name: subscribe.name,
      }),
    )
    await handleSubmit()
  } catch (error: any) {
    console.error(error)
    message.error(error?.message || error)
  } finally {
    loading.value = false
  }
}

const modalSlots = {
  cancel: () =>
    h(
      Button,
      {
        disabled: loading.value,
        onClick: handleCancel,
      },
      () => t('common.cancel'),
    ),
  submit: () =>
    h(
      Button,
      {
        type: 'primary',
        loading: loading.value,
        disabled: !canSave.value,
        onClick: handleSave,
      },
      () => t('common.save'),
    ),
}

defineExpose({ modalSlots })
</script>

<template>
  <div class="flex flex-col gap-8">
    <div class="form-item">
      {{ t('subscribes.importTargetMode') }}
      <Radio
        v-model="mode"
        :options="[
          { label: 'subscribes.importAppendExisting', value: 'existing' },
          { label: 'subscribes.importCreateNew', value: 'new' },
        ]"
      />
    </div>

    <div v-if="mode === 'existing' && manualSubscribes.length > 0" class="form-item">
      {{ t('subscribes.importTargetSubscribe') }}
      <div class="min-w-[65%]">
        <Select v-model="targetSubId" :options="targetSubOptions" class="w-full" />
      </div>
    </div>

    <div v-if="mode === 'new'" class="form-item">
      {{ t('subscribes.importNewSubscribeName') }} *
      <div class="min-w-[65%]">
        <Input v-model="newSubName" class="w-full" />
      </div>
    </div>

    <div class="flex items-center justify-between">
      <div class="text-12">
        <Tag v-if="detectedProxies.length > 0" color="green" size="small">
          {{ t('subscribes.importDetected', { count: detectedProxies.length }) }}
        </Tag>
        <span v-else class="opacity-60">
          {{ t('subscribes.importNoValidNodes') }}
        </span>
      </div>
      <Button type="link" size="small" @click="handlePasteClipboard">
        {{ t('subscribes.importPasteClipboard') }}
      </Button>
    </div>

    <CodeEditor
      v-model="rawInput"
      :placeholder="t('subscribes.importNodesPlaceholder')"
      lang="yaml"
      editable
      class="min-h-[220px]"
    />

    <div v-if="detectedProxies.length > 0" class="flex flex-wrap gap-4 max-h-[96px] overflow-y-auto">
      <Tag v-for="(p, idx) in detectedProxies" :key="idx" color="cyan" size="small">
        {{ p.name }} ({{ p.type }})
      </Tag>
    </div>
  </div>
</template>
